//! Recover native descriptor authority through the still-running VMM endpoint.

use super::Worker;
use crate::catalog::{Execution, Operation};
use crate::escrow_catalog::{self, LeaseRecord};
use crate::grants::{self, WriterGrant};
use crate::ipc::{self, Expected, Fault, FdEntry, Request, Result};
use crate::native_control::Endpoint;
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Value};
use std::fs::File;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::fs::MetadataExt;

#[path = "durable_reader_recovery.rs"]
mod durable_reader_recovery;

type Identity = (u64, u64, u64);

fn request(op: &Operation, execution: &Execution, method: &str, payload: Value) -> Request {
    Request {
        protocol: ipc::PROTOCOL.to_owned(),
        method: method.to_owned(),
        request_id: "native-recovery".to_owned(),
        operation_id: Some(op.operation_id.clone()),
        request_digest: Some(op.request_digest.clone()),
        route_id: Some(execution.route_id.clone()),
        bundle_digest: Some(execution.bundle_digest.clone()),
        expected: Some(Expected {
            instance_id: execution.instance_id.clone(),
            incarnation_id: Some(execution.incarnation_id.clone()),
            execution_epoch: execution.execution_epoch,
        }),
        fd_table: Vec::new(),
        payload,
    }
}

fn identity(file: File) -> Result<Identity> {
    let meta = file
        .metadata()
        .map_err(crate::statepoint_capture::host_io)?;
    Ok((meta.dev(), meta.ino(), meta.len()))
}

fn fd_table<'a>(ids: impl IntoIterator<Item = &'a str>, role: &str) -> Vec<FdEntry> {
    ids.into_iter()
        .enumerate()
        .map(|(index, resource)| FdEntry {
            index,
            resource_id: resource.to_owned(),
            role: role.to_owned(),
        })
        .collect()
}

fn pending(db: &Connection, sql: &str) -> Result<Vec<(String, String)>> {
    let mut query = db.prepare(sql)?;
    let rows = query.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

impl Worker {
    fn recover_network(&mut self, execution: &Execution, attachment: &str) -> Result<()> {
        let lease = self.catalog.tap_lease(attachment)?;
        let evidence = self.catalog.recoverable_network_proof(&lease, execution)?;
        let held_migration = self.catalog.has_migration_source_gate(&lease)?;
        self.verify_live_execution(execution)?;
        let endpoint = Endpoint::load(&self.catalog.db, &execution.incarnation_id, &self.boot)?;
        let inventory = endpoint.inventory()?;
        let mut devices = inventory.devices.iter().filter(|dev| dev["virtio_type"] == 1);
        let uplink = json!({
            "device_id": lease.attachment.device_id,
            "attachment": lease.attachment_digest()?,
            "mac": lease.attachment.mac,
        });
        let original_guest = devices.next().is_some_and(|device| {
            device["device_id"] == lease.attachment.device_id && device["tap"][0] == uplink
        }) && devices.next().is_none();
        let settled = match inventory.source_disposition.as_str() {
            "RUNNING" => matches!(
                inventory.guest_gate.as_str(),
                "idle" | "released" | "aborted" | "expired_thawed" | "failed_thawed"
            ),
            "STANDBY" => inventory.guest_gate == "parked",
            "HELD" if held_migration => inventory.guest_gate == "parked",
            _ => false,
        };
        if !original_guest || !settled {
            return Err(grants::fence_unproven(
                "live VMM did not attest the published TAP and guest gate",
            ));
        }
        let pidfd = self.executions.get(&execution.incarnation_id).ok_or_else(|| {
            grants::fence_unproven("live VMM has no verified process handle")
        })?;
        let (router, port) =
            self.network.recover_port(&self.catalog, execution, &lease, &evidence, pidfd.as_fd(), held_migration)?;
        self.verify_live_execution(execution)?;
        self.network.adopt_recovered_port(&mut self.catalog, &lease, router, port, held_migration)
    }

    fn recover_writer(&mut self, execution: &Execution, grant: &WriterGrant) -> Result<()> {
        let endpoint = Endpoint::load(&self.catalog.db, &execution.incarnation_id, &self.boot)?;
        let set = self
            .catalog
            .writer_set(&grant.operation_id)?
            .ok_or_else(|| grants::fence_unproven("native recovery has no writer reservation"))?;
        let mut backings = Vec::new();
        for head in &set.heads {
            let closure = self.catalog.block_closure(&head.head_resource_id)?;
            backings.push(identity(crate::blocks::open_object(
                &self.objects,
                &closure[0],
                true,
            )?)?);
        }
        let descriptors = endpoint
            .recover_descriptors("writer", &backings)?
            .ok_or_else(|| {
                grants::fence_unproven("live VMM cannot prove its complete writer OFD set")
            })?;
        self.verify_live_execution(execution)?;
        let op = self.catalog.operation(&grant.operation_id)?;
        let mut r = request(
            &op,
            execution,
            "ReconcileWriterSet",
            json!({
                "grant_id":grant.grant_id,"expected_revision":grant.revision
            }),
        );
        r.fd_table = fd_table(
            set.heads.iter().map(|head| head.head_resource_id.as_str()),
            "block_writer",
        );
        self.attach_writer_set(&r, execution, descriptors)?;
        Ok(())
    }

    fn recover_block_reader(&mut self, execution: &Execution, lease: &LeaseRecord) -> Result<()> {
        let endpoint = Endpoint::load(&self.catalog.db, &execution.incarnation_id, &self.boot)?;
        let layers = self.catalog.block_closure(&lease.resource_id)?;
        let mut backings = Vec::new();
        for layer in &layers {
            backings.push(identity(crate::blocks::open_object(
                &self.objects,
                layer,
                false,
            )?)?);
        }
        let descriptors = endpoint
            .recover_descriptors("reader", &backings)?
            .ok_or_else(|| {
                grants::fence_unproven("live VMM cannot prove its complete block reader closure")
            })?;
        self.verify_live_execution(execution)?;
        let op = self.catalog.operation(&lease.operation_id)?;
        let mut r = request(
            &op,
            execution,
            "ReconcileExecutionExports",
            json!({
                "lease_id":lease.lease_id,"expected_revision":lease.revision
            }),
        );
        r.fd_table = fd_table(
            layers.iter().map(|layer| layer.spec.resource_id.as_str()),
            "block_ancestor",
        );
        crate::blocks::reconcile_read(
            &mut self.catalog,
            &self.objects,
            &r,
            execution,
            descriptors,
        )?;
        Ok(())
    }

    fn recover_ram(
        &mut self,
        execution: &Execution,
        resource: &str,
        mut r: Request,
    ) -> Result<bool> {
        let endpoint = Endpoint::load(&self.catalog.db, &execution.incarnation_id, &self.boot)?;
        let identities = self.catalog.backing_identities(resource)?;
        if identities.is_empty() {
            return Err(Fault::new(
                "E_CATALOG",
                "retained RAM has no backing identities",
            ));
        }
        let ordered: Vec<_> = identities.values().copied().collect();
        let Some(descriptors) = endpoint.recover_descriptors("ram", &ordered)? else {
            self.verify_live_execution(execution)?;
            return Ok(false);
        };
        self.verify_live_execution(execution)?;
        let entries: Vec<_> = identities.keys().map(String::as_str).collect();
        let mut files = descriptors.into_iter();
        // Reuse the existing authenticated escrow checks and batch budget.
        for part in entries.chunks(ipc::MAX_FDS) {
            r.fd_table = fd_table(part.iter().copied(), "immutable_backing");
            let current: Vec<OwnedFd> = files.by_ref().take(part.len()).collect();
            self.escrow
                .reexport(&mut self.catalog, &r, execution, current)?;
        }
        Ok(true)
    }

    fn recover_reader(&mut self, execution: &Execution, lease: &LeaseRecord) -> Result<()> {
        let durable: Option<(String, Option<String>)> = self.catalog.db.query_row(
            "SELECT capture_id,reader_identity FROM statepoint_restore_leases WHERE lease_id=?",
            [&lease.lease_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        ).optional()?;
        if let Some((capture, identity)) = durable {
            return self.recover_statepoint_reader(execution, lease, &capture, identity.as_deref());
        }
        if self.catalog.has_managed_block(&lease.resource_id)? {
            return self.recover_block_reader(execution, lease);
        }
        if self.catalog.resource(&lease.resource_id)?["durability"] != "volatile" {
            return Err(grants::fence_unproven("unrecognized durable reader lease"));
        }
        let op = self.catalog.operation(&lease.operation_id)?;
        let r = request(
            &op,
            execution,
            "ReconcileExecutionExports",
            json!({
                "lease_id":lease.lease_id,"expected_revision":lease.revision
            }),
        );
        if !self.recover_ram(execution, &lease.resource_id, r)? {
            self.catalog.update_lease(lease, lease.revision, true)?;
        }
        Ok(())
    }

    fn recover_publisher(&mut self, execution: &Execution, transfer: &str) -> Result<()> {
        let record = self
            .catalog
            .transfer(transfer)?
            .ok_or_else(|| Fault::new("E_CATALOG", "pending RAM transfer is missing"))?;
        let op = self.catalog.operation(&record.operation_id)?;
        let r = request(
            &op,
            execution,
            "ReconcileExecutionExports",
            json!({"transfer_id":transfer}),
        );
        if !self.recover_ram(execution, &record.resource_id, r)? {
            self.catalog.db.execute(
                "INSERT OR IGNORE INTO native_provider_absence VALUES(?,?)",
                params![record.resource_id, execution.incarnation_id],
            )?;
            escrow_catalog::lose_missing_without_provider(&self.catalog.db)?;
        }
        Ok(())
    }

    pub(super) fn recover_live_descriptors(&mut self) -> Result<()> {
        let health = self.catalog.health()?;
        if health["state"] != "recovering" {
            return Ok(());
        }
        // A PID from an earlier host boot can never identify a live provider.
        // Finalization still has to acquire the recorded writer locks and fence
        // its other resources before dropping the execution's ownership.
        let previous_boot = {
            let mut query = self.catalog.db.prepare(
                "SELECT e.incarnation_id FROM executions e
                 WHERE e.phase='unknown' AND e.host_boot_id<>? AND (
                    EXISTS (SELECT 1 FROM native_endpoints n WHERE n.incarnation_id=e.incarnation_id)
                    OR EXISTS (SELECT 1 FROM managed_launches m JOIN operations o USING(operation_id)
                        WHERE m.incarnation_id=e.incarnation_id AND m.operation_id=e.last_operation_id
                          AND o.instance_id=e.instance_id AND o.route_id=e.route_id
                          AND o.bundle_digest=e.bundle_digest AND o.expected_execution_epoch+1=e.execution_epoch))",
            )?;
            let rows = query.query_map([&self.boot], |row| row.get::<_, String>(0))?;
            rows.collect::<rusqlite::Result<Vec<_>>>()?
        };
        for incarnation in previous_boot {
            let execution = self.catalog.execution(&incarnation)?;
            if let Err(error) = self.finalize_scoped_execution(execution) {
                eprintln!("native recovery of previous-boot execution {incarnation}: {error}");
            }
        }
        self.reconnect_native_endpoints()?;
        // A registered target may have consumed the import before the broker
        // died, then exited before publishing any native control endpoint.
        for incarnation in crate::migration_preparation::unpublished_executions(&self.catalog)? {
            let execution = self.catalog.execution(&incarnation)?;
            if self.exit_observed(&execution)? {
                let fault = Fault::new("E_CAPTURE_LOST", "prepared migration KVM exited before readiness");
                if let Err(error) = self.finish_failed_managed_target(execution, &fault) {
                    eprintln!("native recovery of unpublished migration target {incarnation}: {error}");
                }
            }
        }
        let writers = pending(&self.catalog.db, "SELECT e.incarnation_id,g.grant_id
            FROM writer_grants g JOIN executions e USING(incarnation_id) JOIN native_endpoints n USING(incarnation_id)
            WHERE e.phase='registered' AND g.state='unknown' AND g.execution_epoch=e.execution_epoch")?;
        for (incarnation, grant) in writers {
            let e = self.catalog.execution(&incarnation)?;
            let grant = self
                .catalog
                .writer_grant(&grant)?
                .ok_or_else(|| Fault::new("E_CATALOG", "pending native writer grant is missing"))?;
            if let Err(error) = self.recover_writer(&e, &grant) {
                eprintln!("native recovery of writer {}: {error}", grant.grant_id);
            }
        }
        let readers = pending(&self.catalog.db, "SELECT e.incarnation_id,l.lease_id
            FROM fd_leases l JOIN executions e USING(incarnation_id) JOIN native_endpoints n USING(incarnation_id)
            WHERE e.phase='registered' AND l.state='unknown'")?;
        for (incarnation, lease) in readers {
            let e = self.catalog.execution(&incarnation)?;
            let lease = self.catalog.lease(&lease)?;
            if let Err(error) = self.recover_reader(&e, &lease) {
                eprintln!("native recovery of lease {}: {error}", lease.lease_id);
            }
        }
        let publishers = pending(&self.catalog.db, "SELECT e.incarnation_id,t.transfer_id
            FROM fd_transfers t JOIN executions e USING(incarnation_id) JOIN native_endpoints n USING(incarnation_id)
            WHERE e.phase='registered' AND t.state='missing'
              AND EXISTS(SELECT 1 FROM root_refs r WHERE r.owner_kind IN ('operation','fork_capture') AND r.state='active'
                    AND r.owner_id=t.operation_id AND r.resource_id=t.resource_id)
              AND NOT EXISTS(SELECT 1 FROM native_provider_absence a WHERE a.resource_id=t.resource_id AND a.incarnation_id=e.incarnation_id)")?;
        for (incarnation, transfer) in publishers {
            let e = self.catalog.execution(&incarnation)?;
            if let Err(error) = self.recover_publisher(&e, &transfer) {
                eprintln!("native recovery of transfer {transfer}: {error}");
            }
        }
        let attachments = pending(&self.catalog.db, "SELECT e.incarnation_id,t.attachment_id
            FROM network_tap_leases t JOIN executions e USING(incarnation_id)
            JOIN network_kernel_receipts k USING(lease_id)
            WHERE t.state='unknown' AND t.host_boot_id=e.host_boot_id AND t.execution_epoch=e.execution_epoch
              AND t.host_boot_id=(SELECT host_boot_id FROM worker_state)
              AND e.phase IN ('registered','exited')")?;
        let mut retired = false;
        for (incarnation, attachment) in attachments {
            let execution = self.catalog.execution(&incarnation)?;
            let attempt = if execution.phase == "exited" {
                let lease = self.catalog.tap_lease(&attachment)?;
                retired = true;
                self.network.retire_absent_port(&self.catalog, &lease)
            } else {
                self.recover_network(&execution, &attachment)
            };
            if let Err(error) = attempt {
                eprintln!("native network recovery of attachment {attachment}: {error}");
            }
        }
        if retired {
            self.network.cleanup_namespace_pins(&self.catalog)?;
        }
        if !self.catalog.can_complete_managed_recovery()? {
            return Ok(());
        }
        let session = health["broker_session_id"]
            .as_str()
            .ok_or_else(|| Fault::new("E_CATALOG", "native recovery session is missing"))?;
        match self.catalog.complete_recovery(session) {
            Ok(_) => Ok(()),
            Err(error) if error.code == "E_RECOVERING" => Ok(()),
            Err(error) => Err(error),
        }
    }
}

#[cfg(test)]
mod migration_restart_tests {
    use super::*;
    use crate::catalog::Catalog;
    use crate::migration_preparation::unpublished_executions;
    use std::fs;
    use std::process::{Child, Command};

    struct Process(Child);

    impl Drop for Process {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    #[test]
    fn broker_restart_retires_only_the_dead_unpublished_import_execution() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let db = root.join("catalog.sqlite");
        let points = root.join("statepoints");
        let image = points.join("representation-test/memory.bin");
        fs::create_dir_all(image.parent().unwrap()).unwrap();
        fs::create_dir(points.join(".migration-receive")).unwrap();
        fs::write(&image, b"verified import").unwrap();
        let original = image.metadata().unwrap();
        let mut process = Process(Command::new("/usr/bin/sleep").arg("30").spawn().unwrap());
        let pid = process.0.id() as i32;
        let (start, _) = crate::worker::observe_pid(pid).unwrap();
        let catalog = Catalog::open(&db, "boot", "original").unwrap();
        catalog.db.execute_batch(
            "INSERT INTO runtime_bundles VALUES('bundle','binary',1);
             INSERT INTO operations VALUES
                ('original','hibernate','capture-request','deep','source','bundle',1,'source-inc','COMPLETED','NONE',1),
                ('restore','restore_target','ticket','deep','target','bundle',0,NULL,'NEW','NONE',1);
             INSERT INTO executions(incarnation_id,route_id,instance_id,execution_epoch,bundle_digest,host_boot_id,
                                    pid,pid_start_time,uid,phase,last_operation_id)
                VALUES('source-inc','deep','source',1,'bundle','boot',1,1,0,'exited','original');
             INSERT INTO resources VALUES('ram','descriptor','available','durable',1,'{}','digest','original',1);
             INSERT INTO statepoints(capture_id,representation_id,volatile_id,operation_id,source_incarnation_id,
                                     export_json,point_json,phase,manifest_digest,revision)
                VALUES('capture','representation-test','ram','original','source-inc','{}','{}','durable','manifest',1);
             INSERT INTO managed_launches(operation_id,incarnation_id,serve_instance,machine_name,
                                         spec_json,devices_json,vcpus,memory_mib)
                VALUES('restore','target-inc','serve','machine','{}','[]',1,256);
             INSERT INTO managed_state_restores(operation_id,capture_id,mode,volume_map_json)
                VALUES('restore','capture','clone_conflicts','{}');
             INSERT INTO machine_migrations(migration_id,ticket_digest,ticket_json,side,instance_id,native_operation_id,state)
                VALUES('migration','ticket',
                       json_object('mode','live','target',json_object('bundle_digest','bundle','execution',
                         json_object('instance_id','target','incarnation_id','target-inc','execution_epoch',1))),
                       'target','target','restore','imported');
             INSERT INTO root_refs VALUES('disk_closure_import','migration','ram','active',1,'original');"
        ).unwrap();
        catalog
            .db
            .execute(
                "INSERT INTO machine_migration_receipts VALUES('migration','target_kvm',?)",
                [json!({"boot":"boot","pid":pid,"start":start,"ready":true}).to_string()],
            )
            .unwrap();
        assert!(
            unpublished_executions(&catalog).unwrap().is_empty(),
            "queued bootstrap has no execution to retire"
        );
        catalog.db.execute(
            "INSERT INTO executions(incarnation_id,route_id,instance_id,execution_epoch,bundle_digest,host_boot_id,
                                    pid,pid_start_time,uid,phase,last_operation_id)
             VALUES('target-inc','deep','target',1,'bundle','boot',?,?,0,'registered','restore')",
            params![pid, start],
        ).unwrap();
        catalog
            .db
            .execute_batch(
                "INSERT INTO instance_bindings VALUES('deep','target',1,'target-inc','restore');
             INSERT INTO fd_leases VALUES('reader','ram','target-inc','restore','pending',0,1);",
            )
            .unwrap();
        drop(catalog);

        let signal = crate::capture_wake::Wake::new().unwrap();
        let mut worker = Worker {
            catalog: Catalog::open(&db, "boot", "replacement").unwrap(),
            last_gc_row: 0,
            objects: File::open(root).unwrap(),
            boot: "boot".into(),
            admin_uid: 0,
            native_signal: std::sync::mpsc::sync_channel(1).0,
            permits: Default::default(),
            executions: Default::default(),
            launch_observations: Default::default(),
            reserved: Default::default(),
            escrow: Default::default(),
            activation: Default::default(),
            lifecycle: Default::default(),
            resize: Default::default(),
            bucket: crate::bucket_online::Actor::new(),
            network: crate::network_runtime::NetworkRuntime::new(root.into(), None, None).unwrap(),
            statepoints: crate::statepoints::StatePoints::new(points.clone()),
            forks: crate::managed_fork::Actor::new(signal.clone()),
            backup_closures: crate::backup_closure::Actor::with_wake(signal.clone()),
            closure_imports: crate::disk_closure_import::Actor::with_intake(
                &points.join(".migration-receive"),
                signal,
            )
            .unwrap(),
            precopy_target: crate::machine_migration::precopy::TargetPrecopyStore::open(&points)
                .unwrap(),
        };

        worker.recover_live_descriptors().unwrap();
        assert_eq!(
            worker.catalog.execution("target-inc").unwrap().phase,
            "unknown"
        );
        assert!(process.0.try_wait().unwrap().is_none());
        process.0.kill().unwrap();
        process.0.wait().unwrap();
        for change in [
            "UPDATE machine_migrations SET decision_json='{}'",
            "INSERT INTO machine_migration_receipts VALUES('migration','prepare_target','{}')",
            "UPDATE machine_migration_receipts SET result=json_set(result,'$.start',0) WHERE step='target_kvm'",
        ] {
            worker.catalog.db.execute_batch("SAVEPOINT alternate").unwrap();
            worker.catalog.db.execute_batch(change).unwrap();
            assert!(unpublished_executions(&worker.catalog).unwrap().is_empty());
            worker.catalog.db.execute_batch("ROLLBACK TO alternate; RELEASE alternate").unwrap();
        }

        worker.recover_live_descriptors().unwrap();
        assert_eq!(worker.catalog.health().unwrap()["state"], "ready");
        assert_eq!(
            worker.catalog.execution("target-inc").unwrap().phase,
            "exited"
        );
        assert_eq!(worker.catalog.lease("reader").unwrap().state, "released");
        let operation = worker.catalog.operation("restore").unwrap();
        assert_eq!(operation.phase, "ABORTED");
        assert_eq!(
            operation.statepoint.unwrap()["error_code"],
            "E_CAPTURE_LOST"
        );
        assert!(worker.catalog.exists(
            "SELECT EXISTS(SELECT 1 FROM machine_migrations m JOIN root_refs r ON r.owner_id=m.migration_id
             WHERE m.state='imported' AND m.decision_json IS NULL AND r.state='active')", [],
        ).unwrap());
        let retained = image.metadata().unwrap();
        assert_eq!(
            (retained.dev(), retained.ino()),
            (original.dev(), original.ino())
        );
        // Serve can fence and record the same exit before the Worker actor.
        worker.catalog.db.execute(
            "UPDATE managed_state_restores SET error_code=NULL,error_message=NULL WHERE operation_id='restore'",
            [],
        ).unwrap();
        worker.catalog = Catalog::open(&db, "boot", "again").unwrap();
        worker.recover_live_descriptors().unwrap();
        assert_eq!(worker.catalog.health().unwrap()["state"], "ready");
    }
}

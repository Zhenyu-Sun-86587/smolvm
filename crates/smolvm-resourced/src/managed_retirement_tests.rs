use super::*;
use crate::{blocks, managed};
use std::path::Path;

fn request(instance: &str, id: &str, epoch: i64) -> Request {
    Request {
        protocol: crate::ipc::PROTOCOL.into(),
        method: METHOD.into(),
        request_id: id.into(),
        operation_id: Some(id.into()),
        request_digest: Some(crate::ipc::sha256_digest(id.as_bytes())),
        route_id: Some("deep".into()),
        bundle_digest: Some(crate::ipc::sha256_digest(b"bundle")),
        expected: Some(Expected {
            instance_id: instance.into(),
            incarnation_id: None,
            execution_epoch: epoch,
        }),
        fd_table: vec![],
        payload: json!({"name": "machine"}),
    }
}

fn address(revision: i64) -> crate::network_catalog::ReserveNetwork {
    serde_json::from_value(
        json!({"attachment_id":"eth0","network_id":"private","device_id":"eth0",
        "mode":"native","rebind_revision":revision}),
    )
    .unwrap()
}

fn running_system(
    path: &Path,
    objects: &File,
    instance: &str,
) -> (managed::Machine, managed::Plan) {
    let mut c = Catalog::open(path, "old-boot", "first-session").unwrap();
    let import = request("template", "import", 0);
    let bundle = import.bundle_digest.as_deref().unwrap();
    c.register_bundle(bundle, bundle).unwrap();
    c.begin(&import, "catalog").unwrap();
    let bytes = vec![12; 4096];
    let source = tempfile::NamedTempFile::new().unwrap();
    std::os::unix::fs::FileExt::write_all_at(source.as_file(), &bytes, 0).unwrap();
    let base = json!({"resource_id":"base","content_sha256":crate::ipc::sha256_digest(&bytes),"capacity_bytes":4096});
    blocks::create(
        &mut c,
        objects,
        &import.derived("ImportImmutableBlock", base),
        Some(File::open(source.path()).unwrap().into()),
        true,
    )
    .unwrap();
    let data = json!({"resource_id":"data-head","volume_id":"data","capacity_bytes":4096});
    blocks::create(
        &mut c,
        objects,
        &import.derived("CreateWritableHead", data),
        None,
        false,
    )
    .unwrap();
    c.finish(&import, false, 1).unwrap();
    c.db.execute(
        "INSERT INTO product_volumes VALUES('data','deep',?,'owner','ephemeral',1,'available')",
        [bundle],
    )
    .unwrap();
    c.db.execute(
        "INSERT INTO product_machine_volumes VALUES('data',?)",
        [instance],
    )
    .unwrap();
    c.db.execute("INSERT INTO product_volume_attachments VALUES('attach-data','data',?,'data','rw',NULL,'clone','include',0,'reserved',1)", [instance]).unwrap();
    let machine: managed::Machine = serde_json::from_value(json!({
        "name":"machine","boot_profile":"system-debian-v1","cpus":1,"memory_mib":64,"init":"/sbin/init",
        "disks":[{"attachment_id":"attach-root","device_id":"root","role":"root","generation_id":"base","read_only":false},
                 {"attachment_id":"attach-data","device_id":"data","role":"data","volume_id":"data","read_only":false}]
    })).unwrap();
    let mut launch = request(instance, "launch", 0);
    let op = managed::submit(&mut c, &launch, machine.clone()).unwrap();
    let plan = managed::plan(&c, &op).unwrap().unwrap();
    let head = plan.devices[0].head_id.as_ref().unwrap();
    blocks::create(
        &mut c,
        objects,
        &launch.derived("CreateWritableHead", json!(plan.head_spec(head).unwrap())),
        None,
        false,
    )
    .unwrap();
    let execution = c
        .register_execution(
            &op,
            crate::catalog::NewExecution {
                route: "deep",
                bundle,
                expected: &plan.launch.execution,
                boot: "old-boot",
                pid: 123,
                start: 10,
                uid: 1001,
                permit_digest: bundle,
                kernel_import: None,
            },
        )
        .unwrap();
    c.db.execute(
        "INSERT INTO native_endpoints VALUES(?,'/unused',1,1)",
        [&execution.incarnation_id],
    )
    .unwrap();
    c.db.execute(
        "UPDATE managed_launches SET disks_attached=1 WHERE operation_id='launch'",
        [],
    )
    .unwrap();
    launch.expected = Some(plan.launch.execution.clone());
    c.finish(&launch, false, 1).unwrap();
    let live_retirement = request(instance, "live-retirement", 1);
    assert_eq!(
        submit(&mut c, &live_retirement).unwrap_err().code,
        "E_STALE_EXECUTION"
    );
    (machine, plan)
}

#[test]
fn fenced_system_exit_retires_private_and_machine_owned_heads() {
    for boot in ["new-boot", "old-boot"] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("catalog.sqlite");
        let objects = File::open(dir.path()).unwrap();
        let instance = managed::machine_id(&"a".repeat(32), "machine");
        let (_, original) = running_system(&path, &objects, &instance);
        let mut c = Catalog::open(&path, boot, "new-session").unwrap();
        let retire = request(&instance, "retire", 1);
        assert_eq!(submit(&mut c, &retire).unwrap_err().code, "E_RECOVERING");
        let exec = c
            .execution(original.launch.execution.incarnation_id.as_ref().unwrap())
            .unwrap();
        assert_eq!(exec.phase, "unknown");
        // Broker death alone leaves the incarnation and its epoch occupied.
        assert!(c.complete_recovery("new-session").is_err());
        c.db.execute(
            "INSERT INTO writer_sets VALUES('launch','[]','reserved',1)",
            [],
        )
        .unwrap();
        c.db.execute("INSERT INTO writer_reservations SELECT volume_id,head_resource_id,backing_identity,'launch',?,1 FROM volume_heads", [&exec.incarnation_id]).unwrap();
        assert_eq!(
            c.finalize_execution(&exec).unwrap_err().code,
            "E_FENCE_UNPROVEN"
        );
        assert_eq!(c.execution(&exec.incarnation_id).unwrap().phase, "unknown");
        c.db.execute(
            "DELETE FROM writer_reservations WHERE incarnation_id=?",
            [&exec.incarnation_id],
        )
        .unwrap();
        c.finalize_execution(&exec).unwrap();
        c.complete_recovery("new-session").unwrap();
        assert_eq!(
            submit(&mut c, &request(&instance, "wrong-epoch", 0))
                .unwrap_err()
                .code,
            "E_STALE_EXECUTION"
        );
        submit(&mut c, &retire).unwrap();
        reconcile(&mut c, &objects).unwrap();
        assert_eq!(submit(&mut c, &retire).unwrap().phase, "COMPLETED");
        assert_eq!(
            c.db.query_row("SELECT count(*) FROM volume_heads", [], |r| r
                .get::<_, i64>(0))
                .unwrap(),
            0
        );
        assert_eq!(
            c.db.query_row(
                "SELECT state FROM product_volumes WHERE volume_id='data'",
                [],
                |r| r.get::<_, String>(0)
            )
            .unwrap(),
            "deleted"
        );
    }
}

#[test]
fn restart_after_boot_recovery_reattaches_both_heads() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("catalog.sqlite");
    let objects = File::open(dir.path()).unwrap();
    let instance = managed::machine_id(&"a".repeat(32), "machine");
    let (machine, original) = running_system(&path, &objects, &instance);
    let mut c = Catalog::open(&path, "new-boot", "second").unwrap();
    let exec = c
        .execution(original.launch.execution.incarnation_id.as_ref().unwrap())
        .unwrap();
    c.finalize_execution(&exec).unwrap();
    c.complete_recovery("second").unwrap();
    let op = managed::submit(&mut c, &request(&instance, "restart", 1), machine).unwrap();
    let restarted = managed::plan(&c, &op).unwrap().unwrap();
    assert_eq!(restarted.launch.execution.execution_epoch, 2);
    assert_ne!(
        restarted.launch.execution.incarnation_id,
        original.launch.execution.incarnation_id
    );
    assert!(restarted.devices.iter().all(|d| d.reattach));
    assert!(restarted.heads() == original.heads());
}

#[test]
fn upgrade_hands_off_only_cold_system_disks_and_preserves_receipts() {
    for restart in [true, false] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("catalog.sqlite");
        let objects = File::open(dir.path()).unwrap();
        let serve = "a".repeat(32);
        let instance = managed::machine_id(&serve, "machine");
        let (machine, original) = running_system(&path, &objects, &instance);
        let mut c = Catalog::open(&path, "new-boot", "next-session").unwrap();
        let exec = c
            .execution(original.launch.execution.incarnation_id.as_ref().unwrap())
            .unwrap();
        let old = exec.bundle_digest.clone();
        let b = crate::ipc::sha256_digest(b"B");
        let next = crate::ipc::sha256_digest(b"C");
        let tx = c.db.transaction().unwrap();
        assert_eq!(
            crate::bundle_upgrade::handoff(&tx, &serve, &old, &b, &b)
                .unwrap_err()
                .code,
            "E_BUNDLE_UPGRADE_BLOCKED"
        );
        tx.rollback().unwrap();
        c.finalize_execution(&exec).unwrap();
        c.complete_recovery("next-session").unwrap();
        // A cold stop leaves the private address reserved after its TAP is retired.
        c.register_private_network(&crate::network_catalog::RegisterNetwork {
            network_id: "private".into(),
            route_domain_id: "domain".into(),
            cidr: "10.2.0.0/24".into(),
        })
        .unwrap();
        c.db.execute("INSERT INTO network_attachments
            SELECT 'eth0','launch','deep',?,'private','eth0','native',first_ipv4,first_ipv4,'reserved',1
            FROM private_networks WHERE network_id='private'", [&instance]).unwrap();
        for (from, to) in [(&old, &b), (&b, &next)] {
            let tx = c.db.transaction().unwrap();
            crate::bundle_upgrade::handoff(&tx, &serve, from, to, to).unwrap();
            tx.commit().unwrap();
        }
        assert_eq!(
            c.execution(&exec.incarnation_id).unwrap().bundle_digest,
            old
        );
        assert_eq!(c.operation("launch").unwrap().bundle_digest, old);
        let mut req = request(&instance, "after-upgrade", 1);
        assert!(submit(&mut c, &req).is_err());
        req.bundle_digest = Some(next);
        if restart {
            let op = managed::submit(&mut c, &req, machine).unwrap();
            c.db.execute("UPDATE stopped_bundle_owners SET bundle_digest=?", [&b])
                .unwrap();
            assert_eq!(
                c.reserve_network(&req, &address(1)).err().unwrap().code,
                "E_IDEMPOTENCY_CONFLICT"
            );
            c.db.execute(
                "UPDATE stopped_bundle_owners SET bundle_digest=?",
                [&op.bundle_digest],
            )
            .unwrap();
            assert_eq!(
                c.reserve_network(&req, &address(2)).err().unwrap().code,
                "E_STALE_REVISION"
            );
            let reservation = c.reserve_network(&req, &address(1)).unwrap();
            assert_eq!(reservation.operation_id, op.operation_id);
            assert_eq!(reservation.private_ipv4.to_string(), "10.2.0.2");
            let plan = managed::plan(&c, &op).unwrap().unwrap();
            assert!(plan.heads() == original.heads());
            assert!(plan.devices.iter().all(|d| d.reattach));
        } else {
            submit(&mut c, &req).unwrap();
            reconcile(&mut c, &objects).unwrap();
            assert_eq!(c.operation("after-upgrade").unwrap().phase, "COMPLETED");
            assert_eq!(
                c.db.query_row(
                    "SELECT state FROM product_volumes WHERE volume_id='data'",
                    [],
                    |r| r.get::<_, String>(0)
                )
                .unwrap(),
                "deleted"
            );
        }
    }
}

#[test]
fn hibernated_retirement_releases_only_the_exact_saved_root() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("catalog.sqlite");
    let objects = File::open(directory.path()).unwrap();
    let instance = managed::machine_id(&"a".repeat(32), "machine");
    let (_, plan) = running_system(&path, &objects, &instance);
    let mut catalog = Catalog::open(&path, "new-boot", "replacement").unwrap();
    let execution = catalog.execution(plan.launch.execution.incarnation_id.as_ref().unwrap()).unwrap();
    catalog.finalize_execution(&execution).unwrap();
    catalog.complete_recovery("replacement").unwrap();
    catalog.db.execute(
        "INSERT INTO statepoints(capture_id,representation_id,volatile_id,operation_id,source_incarnation_id,export_json,point_json,phase,revision)
         VALUES('saved','base','base','launch',?,'{\"purpose\":\"hibernate\"}','{}','hibernated',1)",
        [&execution.incarnation_id],
    ).unwrap();
    catalog.db.execute("INSERT INTO root_refs VALUES('statepoint_hibernate','saved','base','active',1,'launch')", []).unwrap();
    catalog.db.execute("INSERT INTO root_refs VALUES('statepoint_checkpoint','other','base','active',1,'launch')", []).unwrap();

    let mut retirement = request(&instance, "retire-saved", 1);
    assert_eq!(submit(&mut catalog, &retirement).unwrap_err().code, "E_STATE_CONFLICT");
    retirement.payload["capture_id"] = json!("wrong");
    assert_eq!(submit(&mut catalog, &retirement).unwrap_err().code, "E_STATE_CONFLICT");
    retirement.payload["capture_id"] = json!("saved");
    assert_eq!(submit(&mut catalog, &retirement).unwrap().phase, "NEW");
    reconcile(&mut catalog, &objects).unwrap();
    assert_eq!(submit(&mut catalog, &retirement).unwrap().phase, "COMPLETED");
    let states = catalog.query_vec(
        "SELECT state FROM root_refs WHERE owner_id IN ('saved','other') ORDER BY owner_id",
        [],
        |row| row.get::<_, String>(0),
    ).unwrap();
    assert_eq!(states, ["active", "dropped"]);
}

#[test]
fn console_lookup_is_scoped_to_the_managed_launch_and_bundle() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("catalog.sqlite");
    let objects = File::open(directory.path()).unwrap();
    let instance = managed::machine_id(&"a".repeat(32), "machine");
    let (_, plan) = running_system(&path, &objects, &instance);
    let catalog = Catalog::open(&path, "old-boot", "replacement").unwrap();
    let mut query = request(&instance, "query-console", 1);
    query.payload = json!({"name":"machine","instance_id":instance});
    assert_eq!(managed::console_incarnation(&catalog, &query).unwrap(), plan.launch.execution.incarnation_id);
    query.bundle_digest = Some(crate::ipc::sha256_digest(b"another-bundle"));
    assert_eq!(managed::console_incarnation(&catalog, &query).unwrap(), None);
    query.payload["name"] = json!("another-machine");
    assert!(managed::console_incarnation(&catalog, &query).is_err());
}

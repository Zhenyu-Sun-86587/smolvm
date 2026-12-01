use super::*;
use socket2::{Domain, Type};

#[test]
fn deferred_sockets_follow_committed_keys_and_disconnects() {
    let dir = tempfile::tempdir().unwrap();
    let mut c = Catalog::open(&dir.path().join("catalog"), "boot", "test").unwrap();
    c.db.execute_batch("INSERT INTO runtime_bundles VALUES('bundle','binary',1);
        INSERT INTO operations VALUES('one','launch','digest','deep','vm','bundle',0,NULL,'NEW','NONE',1);
        INSERT INTO operations SELECT 'two',kind,request_digest,route_id,instance_id,bundle_digest,
            expected_execution_epoch,expected_incarnation_id,phase,decision,revision FROM operations WHERE operation_id='one';").unwrap();
    let changes = Changes::install(&mut c.db).unwrap();
    let mut waiters = Waiters::default();
    let subscribe = |waiters: &mut Waiters, id: &str| {
        let (server, client) = Socket::pair(Domain::UNIX, Type::SEQPACKET, None).unwrap();
        let request = Request::for_operation(
            METHOD,
            None,
            None,
            "deep".into(),
            "bundle".into(),
            None,
            json!({"operation_id":id,"instance_id":"vm","after_revision":1}),
        );
        waiters.add(&c, server, request, "bundle".into()).unwrap();
        client
    };
    let one = subscribe(&mut waiters, "one");
    let two = subscribe(&mut waiters, "two");
    c.db.execute_batch(
        "BEGIN; UPDATE operations SET revision=2 WHERE operation_id='two'; ROLLBACK;",
    )
    .unwrap();
    waiters.progress(&c, changes.take()).unwrap();
    assert_eq!(waiters.0["two"].len(), 1);
    c.db.execute(
        "UPDATE operations SET revision=2 WHERE operation_id='one'",
        [],
    )
    .unwrap();
    waiters.progress(&c, changes.take()).unwrap();
    assert!(!waiters.0.contains_key("one"));
    let read = |s: &Socket| -> Value {
        serde_json::from_slice(&ipc::receive_packet(s).unwrap().body).unwrap()
    };
    assert_eq!(read(&one)["result"]["observed"]["revision"], 2);
    assert_eq!(
        read(&subscribe(&mut waiters, "one"))["result"]["changed"],
        true
    );
    drop(two);
    let mut fds = Vec::new();
    waiters.poll(&mut fds);
    assert_eq!(
        unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as _, 0) },
        1
    );
    waiters.reap(&c, &fds);
    assert!(waiters.0.is_empty());
}

#[test]
fn fork_and_access_resolve_linked_rows_to_original_rpc() {
    let dir = tempfile::tempdir().unwrap();
    let c = Catalog::open(&dir.path().join("catalog"), "boot", "test").unwrap();
    c.db.execute_batch("INSERT INTO runtime_bundles VALUES('bundle','bin',1);
        INSERT INTO operations VALUES('parent','fork_batch','d','deep','vm','bundle',1,'source','NEW','NONE',1);
        INSERT INTO operations VALUES('child','restore_target','d','deep','child-vm','bundle',0,NULL,'NEW','NONE',1);
        INSERT INTO executions(incarnation_id,route_id,instance_id,execution_epoch,bundle_digest,host_boot_id,pid,pid_start_time,uid,phase,last_operation_id)
             VALUES('source','deep','vm',1,'bundle','boot',123,1,1001,'registered','parent');
        INSERT INTO managed_fork_batches(operation_id,source_incarnation,serve_instance,capture_id,template,children,session,token,anchor,network_gate,original,stage)
             VALUES('parent','source','serve','cut','{}','[]',1,'hold','gate',0,'RUNNING','waking');
        INSERT INTO managed_fork_children(batch_id,ordinal,name,instance_id,operation_id,prior_epoch)
             VALUES('parent',0,'child','child-vm','child',0);
        INSERT INTO lifecycle_policies(instance_id,bundle_digest,revision,policy_json) VALUES('vm','bundle',1,'{}');
        INSERT INTO lifecycle_decisions(id,instance_id,epoch,policy_revision,activity_seq,kind,origin,stage,disposition,created_at)
             VALUES('wake','vm',1,1,1,'wake','access','queued','pending',1);
        INSERT INTO lifecycle_protections(instance_id,id,kind,principal,epoch,revision,state,reason,wake_operation)
             VALUES('vm','access','wake','user',1,1,'pending','test','wake')").unwrap();
    let mut actor = crate::native_control::actor_db(&dir.path().join("catalog")).unwrap();
    let changes = Changes::install(&mut actor).unwrap();
    let mut waiters = Waiters::default();
    let mut peers = Vec::new();
    for (id, extra) in [
        (
            "parent",
            json!({"after_fork":{"source_released":false,"settled_children":0}}),
        ),
        (
            "access",
            json!({"after_access":{"principal":"user","wake_stage":"queued"}}),
        ),
    ] {
        let mut input = json!({"operation_id":id,"instance_id":"vm","after_revision":1});
        input
            .as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        let req = Request::for_operation(
            METHOD,
            None,
            None,
            "deep".into(),
            "bundle".into(),
            None,
            input,
        );
        let (server, client) = Socket::pair(Domain::UNIX, Type::SEQPACKET, None).unwrap();
        waiters.add(&c, server, req, "bundle".into()).unwrap();
        peers.push(client);
    }
    actor
        .execute_batch(
            "BEGIN; UPDATE operations SET phase='COMPLETED' WHERE operation_id='child';
        UPDATE lifecycle_decisions SET stage='running' WHERE id='wake'; COMMIT;",
        )
        .unwrap();
    waiters.progress(&c, changes.take()).unwrap();
    assert!(waiters.0.is_empty());
    let read = |s: &Socket| -> Value {
        serde_json::from_slice(&ipc::receive_packet(s).unwrap().body).unwrap()
    };
    assert_eq!(read(&peers[0])["result"]["observed"]["settled_children"], 1);
    assert_eq!(
        read(&peers[1])["result"]["observed"]["wake_stage"],
        "running"
    );
}

#[test]
fn bucket_attempt_wakes_only_its_migration_after_commit() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("catalog");
    let c = Catalog::open(&path, "boot", "test").unwrap();
    c.db.execute_batch(r#"INSERT INTO runtime_bundles VALUES('bundle','binary',1);
        INSERT INTO machine_migrations(migration_id,ticket_digest,ticket_json,side,instance_id,native_operation_id,state)
        VALUES ('m1','digest','{"source":{"bundle_digest":"bundle"}}','source','vm','first','complete'),
               ('m2','digest','{"source":{"bundle_digest":"bundle"}}','source','vm','second','preparing')"#).unwrap();
    let mut writer = crate::native_control::actor_db(&path).unwrap();
    let changes = Changes::install(&mut writer).unwrap();
    let mut waiters = Waiters::default();
    let subscribe = |waiters: &mut Waiters, id: &str| {
        let (server, peer) = Socket::pair(Domain::UNIX, Type::SEQPACKET, None).unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let cursor = migration_cursor(&c, "bundle", "vm", id).unwrap();
        let request = Request::for_operation(
            METHOD,
            None,
            None,
            "deep".into(),
            "bundle".into(),
            None,
            json!({"operation_id":id,"instance_id":"vm","after_revision":0,"after_migration_cursor":cursor}),
        );
        waiters.add(&c, server, request, "bundle".into()).unwrap();
        peer
    };
    let first = subscribe(&mut waiters, "first");
    let second = subscribe(&mut waiters, "second");
    let insert = "INSERT INTO bucket_storage_attempts(attempt_id,instance_id,bundle_digest,expected_json,target,phase)
                  VALUES (?,'vm','bundle','{}','automatic','upload')";
    let attempt = crate::managed::key("first", "bucket-boundary", 0);
    let tx = writer.transaction().unwrap();
    tx.execute(insert, [&attempt]).unwrap();
    tx.rollback().unwrap();
    waiters.progress(&c, changes.take()).unwrap();
    assert_eq!(waiters.0.len(), 2);

    writer.execute(insert, [&attempt]).unwrap();
    waiters.progress(&c, changes.take()).unwrap();
    let read = |s: &Socket| -> Value {
        serde_json::from_slice(&ipc::receive_packet(s).unwrap().body).unwrap()
    };
    assert_eq!(
        read(&first)["result"]["observed"]["migration_cursor"],
        migration_cursor(&c, "bundle", "vm", "first").unwrap()
    );
    assert_eq!(waiters.0.len(), 1);

    let tail = subscribe(&mut waiters, "first");
    writer.execute_batch("INSERT INTO operations VALUES('second','launch','digest','deep','vm','bundle',0,NULL,'NEW','NONE',1)").unwrap();
    waiters.progress(&c, changes.take()).unwrap();
    assert_eq!(
        read(&second)["result"]["observed"]["migration_cursor"],
        migration_cursor(&c, "bundle", "vm", "second").unwrap()
    );
    assert_eq!(waiters.0.len(), 1);

    // Even a changed row from a rollback on an existing attempt cannot publish a new cursor.
    let tx = writer.transaction().unwrap();
    tx.execute(
        "UPDATE bucket_storage_attempts SET phase='ready' WHERE attempt_id=?",
        [&attempt],
    )
    .unwrap();
    tx.rollback().unwrap();
    waiters.progress(&c, changes.take()).unwrap();
    assert_eq!(waiters.0.len(), 1);
    for waiter in waiters.0.values_mut().flatten() {
        waiter.deadline = Instant::now();
    }
    waiters.reap(&c, &[]);
    assert_eq!(
        read(&tail)["result"],
        json!({"changed":false,"observed":null})
    );
    assert!(waiters.0.is_empty());
}

#[test]
fn wake_dispatch_resolves_only_committed_demand_on_the_affected_instance() {
    let dir = tempfile::tempdir().unwrap();
    let mut catalog = Catalog::open(&dir.path().join("catalog"), "boot", "test").unwrap();
    let db = &mut catalog.db;
    db.execute_batch("INSERT INTO runtime_bundles VALUES('bundle','bin',1);
        INSERT INTO lifecycle_policies(instance_id,bundle_digest,revision,policy_json) VALUES
            ('vm','bundle',1,'{}'), ('other','bundle',1,'{}');
        INSERT INTO operations VALUES
            ('restore','vm_restore','d','deep','vm','bundle',1,NULL,'NEW','NONE',1),
            ('unrelated','vm_restore','d','deep','other','bundle',1,NULL,'NEW','NONE',1);").unwrap();
    let changes = Changes::install(db).unwrap();
    let insert = "INSERT INTO lifecycle_protections(instance_id,id,kind,principal,epoch,revision,state,reason)
        VALUES('vm','access','wake','user',1,1,'pending','test')";
    let tx = db.transaction().unwrap();
    tx.execute(insert, []).unwrap();
    tx.rollback().unwrap();
    assert!(waking_instances(&catalog, &changes.take()).unwrap().is_empty());

    catalog.db.execute(insert, []).unwrap();
    let expected = HashSet::from(["vm".to_owned()]);
    assert_eq!(waking_instances(&catalog, &changes.take()).unwrap(), expected);
    catalog.db.execute("UPDATE operations SET phase='COMPLETED' WHERE operation_id='unrelated'", []).unwrap();
    assert!(waking_instances(&catalog, &changes.take()).unwrap().is_empty());
    catalog.db.execute("UPDATE operations SET phase='ABORTED' WHERE operation_id='restore'", []).unwrap();
    assert_eq!(waking_instances(&catalog, &changes.take()).unwrap(), expected);
    catalog.db.execute("UPDATE lifecycle_protections SET state='released'", []).unwrap();
    assert!(waking_instances(&catalog, &changes.take()).unwrap().is_empty());
}

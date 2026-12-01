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

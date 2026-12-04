//! Authoritative names for published IPv4 attachments in one private router.

use rusqlite::{Connection, OpenFlags};
use smolvm_network::dns;
use std::io;
use std::net::{IpAddr, Ipv4Addr, UdpSocket};
use std::os::fd::{AsRawFd, BorrowedFd};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

const DNS_PORT: u16 = 53;
const RESPONSE_TTL: u32 = 5;

pub(crate) fn valid_name(name: &str) -> bool {
    (3..=253).contains(&name.len())
        && name.contains('.')
        && name.split('.').all(|label| {
            let alnum = |b: &u8| b.is_ascii_lowercase() || b.is_ascii_digit();
            label.len() <= 63
                && label.as_bytes().first().is_some_and(alnum)
                && label.as_bytes().last().is_some_and(alnum)
                && label.as_bytes().iter().all(|b| alnum(b) || *b == b'-')
        })
}

pub(crate) struct Resolver {
    running: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Resolver {
    pub(crate) fn start(
        namespace: BorrowedFd<'_>,
        gateway: Ipv4Addr,
        catalog: &Path,
        network_id: &str,
        host_bound: crate::host_bound::Routes,
        overlay: crate::network::overlay::DnsView,
    ) -> io::Result<Self> {
        let db = Connection::open_with_flags(
            catalog,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )
        .map_err(io::Error::other)?;
        db.busy_timeout(Duration::from_millis(50))
            .map_err(io::Error::other)?;
        let socket = thread::scope(|threads| {
            threads
                .spawn(move || {
                    // Namespace changes are confined to the socket creation thread.
                    if unsafe { libc::setns(namespace.as_raw_fd(), libc::CLONE_NEWNET) } != 0 {
                        return Err(io::Error::last_os_error());
                    }
                    UdpSocket::bind((gateway, DNS_PORT))
                })
                .join()
                .map_err(|_| io::Error::other("private DNS socket setup panicked"))?
        })?;
        socket.set_read_timeout(Some(Duration::from_millis(200)))?;
        let network_id = network_id.to_owned();
        let running = Arc::new(AtomicBool::new(true));
        let active = running.clone();
        let thread = thread::Builder::new()
            .name("worker-private-dns".to_owned())
            .spawn(move || {
                let mut query = [0; 4096];
                while active.load(Ordering::Relaxed) {
                    match socket.recv_from(&mut query) {
                        Ok((n, peer)) => {
                            if let Some(reply) =
                                answer(&db, &network_id, &host_bound, &overlay, peer.ip(), &query[..n])
                            {
                                let _ = socket.send_to(&reply, peer);
                            }
                        }
                        Err(error)
                            if matches!(
                                error.kind(),
                                io::ErrorKind::WouldBlock
                                    | io::ErrorKind::TimedOut
                                    | io::ErrorKind::Interrupted
                            ) =>
                        {
                            ()
                        }
                        Err(_) => break,
                    }
                }
            })?;
        Ok(Self {
            running,
            thread: Some(thread),
        })
    }
}

impl Drop for Resolver {
    fn drop(&mut self) {
        self.running.store(false, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn answer(
    db: &Connection,
    network: &str,
    host_bound: &crate::host_bound::Routes,
    overlay: &crate::network::overlay::DnsView,
    peer: IpAddr,
    packet: &[u8],
) -> Option<Vec<u8>> {
    if !dns::is_plain_query(packet) {
        return None;
    }
    let name = dns::normalize_hostname(&dns::question_name(packet)?)?;
    if matches!(peer, IpAddr::V4(source) if host_bound.covers(source, &name)) {
        return Some(dns::addresses_response(
            packet,
            &[IpAddr::V4(crate::host_bound::ADDRESS)],
            1,
        ));
    }
    let address = match peer {
        IpAddr::V4(peer) => lookup(db, network, &name, peer).and_then(|entry| match entry {
            Some(_) => Ok(entry),
            None => match overlay.lookup(peer, &name) {
                Some(address) => Ok(Some(address)),
                None => crate::packet_wake::sleeping_address(db, network, &name, peer),
            },
        }),
        IpAddr::V6(_) => Ok(None),
    };
    let mut reply = match address {
        Ok(Some(address)) => dns::addresses_response(packet, &[IpAddr::V4(address)], RESPONSE_TTL),
        Ok(None) => dns::error_response(packet, dns::DNS_RCODE_NXDOMAIN),
        Err(_) => dns::error_response(packet, dns::DNS_RCODE_SERVFAIL),
    };
    reply[2] |= 0x04; // authoritative answer
    reply[3] &= !0x80; // no recursion
    Some(reply)
}

fn lookup(
    db: &Connection,
    network: &str,
    name: &str,
    peer: Ipv4Addr,
) -> rusqlite::Result<Option<Ipv4Addr>> {
    let mut query = db.prepare_cached(
        "SELECT address.private_ipv4,e.pid,e.pid_start_time,address.instance_id,source.instance_id FROM network_dns_names dns
         JOIN network_attachments address USING(attachment_id)
         JOIN network_attachments source ON source.network_id=dns.network_id AND source.private_ipv4=?3
           AND source.state='reserved'
         JOIN network_tap_leases source_tap ON source_tap.attachment_id=source.attachment_id
           AND source_tap.operation_id=source.operation_id AND source_tap.state='attached'
         JOIN instance_bindings source_binding ON source_binding.route_id=source_tap.route_id
           AND source_binding.instance_id=source_tap.instance_id
           AND source_binding.incarnation_id=source_tap.incarnation_id
           AND source_binding.execution_epoch=source_tap.execution_epoch
         JOIN network_tap_leases tap ON tap.attachment_id=address.attachment_id AND tap.operation_id=address.operation_id
         LEFT JOIN network_kernel_receipts proof ON proof.lease_id=tap.lease_id
         JOIN executions e ON e.incarnation_id=tap.incarnation_id AND e.execution_epoch=tap.execution_epoch
         LEFT JOIN machine_dns_aliases alias ON alias.instance_id=address.instance_id
         LEFT JOIN managed_launches launch ON launch.incarnation_id=tap.incarnation_id
         JOIN instance_bindings b ON b.route_id=tap.route_id AND b.instance_id=tap.instance_id
              AND b.incarnation_id=tap.incarnation_id AND b.execution_epoch=tap.execution_epoch
         JOIN operations o ON o.operation_id=tap.operation_id
         JOIN worker_state w ON w.singleton=1 AND w.host_boot_id=tap.host_boot_id
              AND w.broker_session_id=coalesce(proof.adopted_session_id,tap.broker_session_id)
         WHERE dns.network_id=?1
           AND (dns.name=?2 OR coalesce(alias.name,json_extract(launch.spec_json,'$.hostname')||'.machine.private')=?2)
           AND address.state='reserved' AND e.phase='registered'
           AND tap.state='attached' AND w.recovering=0 AND o.phase='COMPLETED'
           AND NOT EXISTS(SELECT 1 FROM machine_migration_source_taps f
             WHERE f.lease_id IN (tap.lease_id,source_tap.lease_id) AND f.phase<>'reopened')
           AND (EXISTS(SELECT 1 FROM initial_network_activations i WHERE i.lease_id=tap.lease_id AND i.phase='open')
             OR EXISTS(SELECT 1 FROM target_activations a WHERE a.operation_id=tap.operation_id AND a.phase='released'
                AND a.decision='commit' AND a.incarnation_id=tap.incarnation_id AND a.execution_epoch=tap.execution_epoch
                AND json_extract(a.binding_json, '$.network.target.lease_id')=tap.lease_id))",
    )?;
    let mut candidates = query.query(rusqlite::params![network, name, u32::from(peer)])?;
    let mut answer = None;
    while let Some(row) = candidates.next()? {
        let (address, pid, start, target, source) = (
            row.get::<_, u32>(0)?, row.get::<_, i32>(1)?, row.get::<_, i64>(2)?,
            row.get::<_, String>(3)?, row.get::<_, String>(4)?,
        );
        if !crate::network_memberships::allowed(db, &source, &target)?
            || !crate::worker::observe_pid(pid).ok().is_some_and(|(observed, _)| observed == start) {
            continue;
        }
        if answer.replace(Ipv4Addr::from(address)).is_some() {
            return Ok(None);
        }
    }
    Ok(answer)
}

pub(crate) fn machine_name(db: &Connection, instance: &str, incarnation: &str) -> rusqlite::Result<Option<String>> {
    db.query_row(
        "SELECT coalesce((SELECT name FROM machine_dns_aliases WHERE instance_id=?1),
                         (SELECT json_extract(spec_json,'$.hostname')||'.machine.private' FROM managed_launches WHERE incarnation_id=?2))",
        rusqlite::params![instance, incarnation], |row| row.get(0),
    )
}

pub(crate) fn set_machine_name(db: &Connection, instance: &str, name: &str) -> crate::ipc::Result<()> {
    if !valid_name(name) || !name.strip_suffix(".machine.private").is_some_and(|label| !label.contains('.')) {
        return Err(crate::ipc::Fault::invalid("invalid private machine name"));
    }
    db.execute(
        "INSERT INTO machine_dns_aliases(instance_id,name) VALUES(?1,?2)
         ON CONFLICT(instance_id) DO UPDATE SET name=excluded.name WHERE name<>excluded.name",
        rusqlite::params![instance, name],
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network_memberships::{self, Membership};
    use rusqlite::params;

    #[test]
    fn private_name_follows_current_address_and_checks_both_memberships() {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(include_str!("schema_network_memberships.sql")).unwrap();
        db.execute_batch(include_str!("schema_machine_dns_aliases.sql")).unwrap();
        db.execute_batch("
            CREATE TABLE network_dns_names(attachment_id TEXT, network_id TEXT, name TEXT);
            CREATE TABLE network_attachments(attachment_id TEXT, network_id TEXT, private_ipv4 INTEGER, instance_id TEXT, state TEXT, operation_id TEXT);
            CREATE TABLE network_tap_leases(attachment_id TEXT, operation_id TEXT, state TEXT, route_id TEXT, instance_id TEXT,
                incarnation_id TEXT, execution_epoch INTEGER, lease_id TEXT, host_boot_id TEXT, broker_session_id TEXT);
            CREATE TABLE instance_bindings(route_id TEXT, instance_id TEXT, incarnation_id TEXT, execution_epoch INTEGER);
            CREATE TABLE executions(incarnation_id TEXT, execution_epoch INTEGER, pid INTEGER, pid_start_time INTEGER, phase TEXT);
            CREATE TABLE managed_launches(incarnation_id TEXT, spec_json TEXT);
            CREATE TABLE operations(operation_id TEXT, phase TEXT);
            CREATE TABLE worker_state(singleton INTEGER, host_boot_id TEXT, broker_session_id TEXT, recovering INTEGER);
            CREATE TABLE network_kernel_receipts(lease_id TEXT, adopted_session_id TEXT);
            CREATE TABLE machine_migration_source_taps(lease_id TEXT, phase TEXT);
            CREATE TABLE initial_network_activations(lease_id TEXT, phase TEXT);
            CREATE TABLE target_activations(operation_id TEXT, stage TEXT, phase TEXT, decision TEXT, incarnation_id TEXT,
                execution_epoch INTEGER, binding_json TEXT);
            INSERT INTO worker_state VALUES(1,'boot','broker',0);
        ").unwrap();
        let pid = std::process::id() as i32;
        let (start, _) = crate::worker::observe_pid(pid).unwrap();
        let source = Ipv4Addr::new(10, 44, 10, 2);
        let old = Ipv4Addr::new(10, 44, 10, 3);
        let next = Ipv4Addr::new(10, 44, 10, 9);
        for (id, address) in [("source", source), ("target", old)] {
            db.execute("INSERT INTO network_dns_names VALUES(?1,'local',?1||'.private')", [id]).unwrap();
            db.execute("INSERT INTO network_attachments VALUES(?1,'local',?2,?1,'reserved',?1)", params![id,u32::from(address)]).unwrap();
            db.execute("INSERT INTO network_tap_leases VALUES(?1,?1,'attached','deep',?1,?1,1,?1,'boot','broker')", [id]).unwrap();
            db.execute("INSERT INTO instance_bindings VALUES('deep',?1,?1,1)", [id]).unwrap();
            db.execute("INSERT INTO executions VALUES(?1,1,?2,?3,'registered')", params![id,pid,start]).unwrap();
            db.execute("INSERT INTO managed_launches VALUES(?1,json_object('hostname',?1))", [id]).unwrap();
            db.execute("INSERT INTO operations VALUES(?1,'COMPLETED')", [id]).unwrap();
            db.execute("INSERT INTO initial_network_activations VALUES(?1,'open')", [id]).unwrap();
        }
        let answer = || lookup(&db, "local", "target.machine.private", source).unwrap();
        assert_eq!(answer(), Some(old));
        db.execute("UPDATE network_attachments SET private_ipv4=? WHERE instance_id='target'", [u32::from(next)]).unwrap();
        assert_eq!(answer(), Some(next));
        network_memberships::seed(&db, "target", &Membership { policy_revision: 2, isolated: true, networks: vec![] }).unwrap();
        assert_eq!(answer(), None);
        network_memberships::seed(&db, "target", &Membership { policy_revision: 3, isolated: true, networks: vec!["team".into()] }).unwrap();
        assert_eq!(answer(), None);
        network_memberships::seed(&db, "source", &Membership { policy_revision: 2, isolated: false, networks: vec!["team".into()] }).unwrap();
        assert_eq!(answer(), Some(next));
        set_machine_name(&db, "target", "new-name.machine.private").unwrap();
        assert_eq!(answer(), None);
        assert_eq!(lookup(&db, "local", "new-name.machine.private", source).unwrap(), Some(next));
        assert_eq!(lookup(&db, "local", "target.private", source).unwrap(), Some(next));
    }
}

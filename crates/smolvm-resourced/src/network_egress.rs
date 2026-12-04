//! Single-machine policy for the self-host installation's IPv4 uplink.
use crate::catalog::Catalog;
use crate::ipc::{Fault, Result};
use crate::network::topology::{nft, probe_json};
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use smolvm_network::{dns, dns_cache::Query};
use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;
use std::fs::File;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

pub(crate) const TABLE_PREFIX: &str = "sm_egress_";
const UPLINK: &str = "df-out";
const PUBLIC_DNS: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(169, 254, 245, 1)), 53);
const DNS_TIMEOUT: Duration = Duration::from_secs(2);
const DNS_WORKERS: usize = 4;
const DNS_RCODE_REFUSED: u16 = 5;
const MAX_ENTRIES: usize = 256;

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Policy {
    pub policy_revision: i64,
    pub hosts: Vec<String>,
    pub cidrs: Vec<String>,
    pub deny_all: bool,
}

#[derive(Clone, Copy)]
struct Prefix {
    address: Ipv4Addr,
    length: u8,
}

impl Prefix {
    fn parse(value: &str) -> Option<Self> {
        let (address, length) = value.split_once('/')?;
        let address = address.parse().ok()?;
        let length: u8 = length.parse().ok()?;
        if length > 32 || u32::from(address) & !Self::mask(length) != 0 {
            return None;
        }
        Some(Self { address, length })
    }

    fn mask(length: u8) -> u32 {
        u32::MAX.checked_shl(32 - u32::from(length)).unwrap_or(0)
    }

    fn is_public(self) -> bool {
        // Match the platform's public destination validation. TEST-NET ranges can
        // still be used as controlled destinations for isolated acceptance.
        const NON_PUBLIC: [([u8; 4], u8); 10] = [
            ([0, 0, 0, 0], 8),
            ([10, 0, 0, 0], 8),
            ([100, 64, 0, 0], 10),
            ([127, 0, 0, 0], 8),
            ([169, 254, 0, 0], 16),
            ([172, 16, 0, 0], 12),
            ([192, 0, 0, 0], 24),
            ([192, 168, 0, 0], 16),
            ([198, 18, 0, 0], 15),
            ([224, 0, 0, 0], 3),
        ];
        NON_PUBLIC.iter().all(|&(network, length)| {
            let mask = Self::mask(length.min(self.length));
            u32::from(self.address) & mask != u32::from_be_bytes(network) & mask
        })
    }
}

impl Policy {
    pub(crate) fn validate(&self) -> Result<()> {
        if self.policy_revision < 1
            || self.hosts.len().saturating_add(self.cidrs.len()) > MAX_ENTRIES
            || (self.deny_all && !(self.hosts.is_empty() && self.cidrs.is_empty()))
            || !self
                .hosts
                .iter()
                .all(|host| crate::network_dns::valid_name(host.strip_prefix("*.").unwrap_or(host)))
            || !self
                .cidrs
                .iter()
                .all(|prefix| Prefix::parse(prefix).is_some_and(Prefix::is_public))
        {
            return Err(Fault::invalid("invalid egress allowlist or revision"));
        }
        Ok(())
    }

    fn open(&self) -> bool {
        !self.deny_all && self.hosts.is_empty() && self.cidrs.is_empty()
    }

    fn permits_name(&self, name: &str) -> bool {
        self.hosts.iter().any(|host| match host.strip_prefix("*.") {
            Some(suffix) => name
                .strip_suffix(suffix)
                .is_some_and(|prefix| prefix.ends_with('.')),
            None => name == host,
        })
    }
}

pub(crate) fn read(catalog: &Catalog, instance: &str) -> Result<Policy> {
    let raw: Option<String> = catalog
        .db
        .query_row(
            "SELECT policy_json FROM network_egress_allowlists WHERE instance_id=?",
            [instance],
            |row| row.get(0),
        )
        .optional()?;
    let Some(raw) = raw else {
        return Ok(Policy::default());
    };
    let policy: Policy =
        serde_json::from_str(&raw).map_err(|error| Fault::new("E_CATALOG", error.to_string()))?;
    policy
        .validate()
        .map_err(|error| Fault::new("E_CATALOG", error.message))?;
    Ok(policy)
}

pub(crate) fn record(catalog: &Catalog, instance: &str, desired: &Policy) -> Result<()> {
    let raw = serde_json::to_string(desired).map_err(|error| Fault::invalid(error.to_string()))?;
    catalog.db.execute(
        "INSERT INTO network_egress_allowlists(instance_id,policy_json) VALUES(?,?)
         ON CONFLICT(instance_id) DO UPDATE SET policy_json=excluded.policy_json",
        params![instance, raw],
    )?;
    Ok(())
}

pub(crate) fn has_uplink(namespace: BorrowedFd<'_>) -> io::Result<bool> {
    let routes = probe_json(namespace, "ip", &["-j", "-4", "route", "show", "default"])?;
    let routes = routes
        .as_array()
        .ok_or_else(|| io::Error::other("invalid IPv4 route inventory"))?;
    let gateway = PUBLIC_DNS.ip().to_string();
    Ok(routes
        .iter()
        .any(|route| route["dev"] == UPLINK && route["gateway"] == gateway))
}

struct Installed {
    policy: Policy,
    learned: BTreeMap<Ipv4Addr, Instant>,
}

type Policies = Arc<Mutex<HashMap<Ipv4Addr, Installed>>>;

#[derive(Clone, Default)]
pub(crate) struct Firewall {
    policies: Policies,
    resolver: Arc<Mutex<Option<Resolver>>>,
}

fn poisoned() -> io::Error {
    io::Error::other("egress firewall lock poisoned")
}

impl Firewall {
    pub(crate) fn install(
        &self,
        namespace: &File,
        gateway: Ipv4Addr,
        source: Ipv4Addr,
        policy: Policy,
        recovering: bool,
    ) -> io::Result<()> {
        let dns_port = if policy.open() || policy.policy_revision == 0 {
            None
        } else {
            let mut resolver = self.resolver.lock().map_err(|_| poisoned())?;
            if resolver.is_none() {
                *resolver = Some(Resolver::start(
                    namespace.try_clone()?,
                    gateway,
                    self.policies.clone(),
                )?);
            }
            resolver.as_ref().map(|resolver| resolver.port)
        };
        let mut policies = self.policies.lock().map_err(|_| poisoned())?;
        if !recovering
            && policies
                .get(&source)
                .is_some_and(|installed| installed.policy == policy)
        {
            return Ok(());
        }
        if !recovering && policy == Policy::default() && !policies.contains_key(&source) {
            return Ok(());
        }
        nft(
            namespace.as_fd(),
            &rules(gateway, source, &policy, dns_port),
        )?;
        if policy == Policy::default() {
            policies.remove(&source);
        } else {
            policies.insert(
                source,
                Installed {
                    policy,
                    learned: BTreeMap::new(),
                },
            );
        }
        Ok(())
    }
}

fn table_name(source: Ipv4Addr) -> String {
    format!("{TABLE_PREFIX}{:08x}", u32::from(source))
}

fn rules(gateway: Ipv4Addr, source: Ipv4Addr, policy: &Policy, dns_port: Option<u16>) -> String {
    let table = table_name(source);
    let mut script = format!("add table ip {table}\ndelete table ip {table}\n");
    if policy.open() {
        return script;
    }
    writeln!(script, "add table ip {table}").unwrap();
    let dns = PUBLIC_DNS.ip();
    let peer = format!("p{:08x}", u32::from(source));
    if !policy.hosts.is_empty() {
        writeln!(
            script,
            "add set ip {table} learned {{ type ipv4_addr; flags timeout; }}"
        )
        .unwrap();
    }
    if let Some(port) = dns_port {
        writeln!(script, "add chain ip {table} dns {{ type nat hook prerouting priority dstnat; policy accept; }}").unwrap();
        for transport in ["udp", "tcp"] {
            writeln!(script, "add rule ip {table} dns iifname \"{peer}\" ip saddr {source} ip daddr {dns} {transport} dport 53 dnat to {gateway}:{port}").unwrap();
        }
    }
    writeln!(
        script,
        "add chain ip {table} forward {{ type filter hook forward priority 5; policy accept; }}"
    )
    .unwrap();
    let scope = format!(
        "add rule ip {table} forward iifname \"{peer}\" oifname \"{UPLINK}\" ip saddr {source}"
    );
    writeln!(script, "{scope} ct direction reply accept").unwrap();
    // Existing raw connections to the transit resolver cannot bypass the DNS relay.
    writeln!(script, "{scope} ip daddr {dns} drop").unwrap();
    for prefix in policy
        .cidrs
        .iter()
        .filter_map(|prefix| Prefix::parse(prefix))
    {
        writeln!(
            script,
            "{scope} ip daddr {}/{} accept",
            prefix.address, prefix.length,
        )
        .unwrap();
    }
    if !policy.hosts.is_empty() {
        writeln!(script, "{scope} ip daddr @learned accept").unwrap();
    }
    writeln!(script, "{scope} counter drop").unwrap();
    script
}

struct Resolver {
    port: u16,
    running: Arc<AtomicBool>,
    workers: Vec<JoinHandle<()>>,
}

impl Resolver {
    fn start(namespace: File, gateway: Ipv4Addr, policies: Policies) -> io::Result<Self> {
        thread::Builder::new()
            .name("prepare-public-dns".into())
            .spawn(move || {
                if unsafe { libc::setns(namespace.as_raw_fd(), libc::CLONE_NEWNET) } != 0 {
                    return Err(io::Error::last_os_error());
                }
                let udp = UdpSocket::bind((gateway, 0))?;
                udp.set_read_timeout(Some(Duration::from_millis(200)))?;
                let port = udp.local_addr()?.port();
                let tcp = TcpListener::bind((gateway, port))?;
                tcp.set_nonblocking(true)?;
                let proxy = Arc::new(DnsProxy {
                    namespace,
                    gateway,
                    policies,
                });
                let mut resolver = Self {
                    port,
                    running: Arc::new(AtomicBool::new(true)),
                    workers: Vec::new(),
                };
                for _ in 0..DNS_WORKERS {
                    let (socket, udp_proxy, running) =
                        (udp.try_clone()?, proxy.clone(), resolver.running.clone());
                    resolver.workers.push(
                        thread::Builder::new()
                            .name("worker-public-dns-udp".into())
                            .spawn(move || {
                                let mut packet = [0; smolvm_network::dns_forward::DNS_MAX_MSG];
                                while running.load(Ordering::Relaxed) {
                                    if let Ok((length, peer)) = socket.recv_from(&mut packet) {
                                        let answer =
                                            udp_proxy.answer(peer, &packet[..length], false);
                                        let _ = socket.send_to(&answer, peer);
                                    }
                                }
                            })?,
                    );
                    let (socket, tcp_proxy, running) =
                        (tcp.try_clone()?, proxy.clone(), resolver.running.clone());
                    resolver.workers.push(
                        thread::Builder::new()
                            .name("worker-public-dns-tcp".into())
                            .spawn(move || {
                                let mut poll = libc::pollfd {
                                    fd: socket.as_raw_fd(),
                                    events: libc::POLLIN,
                                    revents: 0,
                                };
                                while running.load(Ordering::Relaxed) {
                                    if unsafe { libc::poll(&mut poll, 1, 200) } > 0 {
                                        if let Ok((mut stream, peer)) = socket.accept() {
                                            let _ =
                                                exchange_guest_tcp(&tcp_proxy, &mut stream, peer);
                                        }
                                    }
                                }
                            })?,
                    );
                }
                Ok(resolver)
            })?
            .join()
            .map_err(|_| io::Error::other("public DNS setup panicked"))?
    }
}

impl Drop for Resolver {
    fn drop(&mut self) {
        self.running.store(false, Ordering::Relaxed);
        for worker in self.workers.drain(..) {
            let _ = worker.join();
        }
    }
}

struct DnsProxy {
    namespace: File,
    gateway: Ipv4Addr,
    policies: Policies,
}

impl DnsProxy {
    fn answer(&self, peer: SocketAddr, packet: &[u8], tcp: bool) -> Vec<u8> {
        let Some(query) = Query::parse(packet, &[PUBLIC_DNS]) else {
            return dns::error_response(packet, dns::DNS_RCODE_SERVFAIL);
        };
        let Some(name) = dns::question_name(packet).and_then(|name| dns::normalize_hostname(&name))
        else {
            return dns::error_response(packet, dns::DNS_RCODE_SERVFAIL);
        };
        let IpAddr::V4(source) = peer.ip() else {
            return dns::error_response(packet, DNS_RCODE_REFUSED);
        };
        let revision = self.policies.lock().ok().and_then(|policies| {
            let installed = policies.get(&source)?;
            (installed.policy.open() || installed.policy.permits_name(&name))
                .then_some(installed.policy.policy_revision)
        });
        let Some(revision) = revision else {
            return dns::error_response(packet, DNS_RCODE_REFUSED);
        };
        match self.upstream(packet, tcp) {
            Ok(answer) if query.answered_by(&answer) => {
                if self.learn(source, revision, &answer).is_ok() {
                    return answer;
                }
            }
            _ => {}
        }
        dns::error_response(packet, dns::DNS_RCODE_SERVFAIL)
    }

    fn upstream(&self, packet: &[u8], tcp: bool) -> io::Result<Vec<u8>> {
        let bind = (self.gateway, 0);
        if tcp {
            let socket = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None)?;
            socket.bind(&SocketAddr::from(bind).into())?;
            socket.connect_timeout(&PUBLIC_DNS.into(), DNS_TIMEOUT)?;
            let mut stream: TcpStream = socket.into();
            stream.set_write_timeout(Some(DNS_TIMEOUT))?;
            write_frame(&mut stream, packet)?;
            read_frame(&mut stream)
        } else {
            let socket = UdpSocket::bind(bind)?;
            socket.set_read_timeout(Some(DNS_TIMEOUT))?;
            socket.connect(PUBLIC_DNS)?;
            socket.send(packet)?;
            let mut answer = vec![0; smolvm_network::dns_forward::DNS_MAX_MSG];
            let length = socket.recv(&mut answer)?;
            answer.truncate(length);
            Ok(answer)
        }
    }

    fn learn(&self, source: Ipv4Addr, revision: i64, answer: &[u8]) -> io::Result<()> {
        let mut policies = self.policies.lock().map_err(|_| poisoned())?;
        let installed = policies
            .get_mut(&source)
            .filter(|entry| entry.policy.policy_revision == revision)
            .ok_or_else(|| io::Error::other("egress policy changed during DNS query"))?;
        if installed.policy.open() {
            return Ok(());
        }
        let now = Instant::now();
        let table = table_name(source);
        installed.learned.retain(|_, expiry| *expiry > now);
        let mut answers = BTreeMap::<_, u32>::new();
        for (address, ttl) in dns::answer_ip_records(answer) {
            if let IpAddr::V4(address) = address {
                if !(Prefix {
                    address,
                    length: 32,
                })
                .is_public()
                {
                    continue;
                }
                answers
                    .entry(address)
                    .and_modify(|old| *old = (*old).min(ttl))
                    .or_insert(ttl);
            }
        }
        let mut script = String::new();
        let mut refreshed = Vec::new();
        for (address, ttl) in answers {
            let expiry = now + Duration::from_secs(u64::from(ttl));
            let prior = installed.learned.get(&address);
            if ttl == 0 || prior.is_some_and(|last| *last >= expiry) {
                continue;
            }
            if prior.is_some() {
                writeln!(script, "destroy element ip {table} learned {{ {address} }}").unwrap();
            }
            writeln!(
                script,
                "add element ip {table} learned {{ {address} timeout {ttl}s }}"
            )
            .unwrap();
            refreshed.push((address, ttl));
        }
        if !script.is_empty() {
            nft(self.namespace.as_fd(), &script)?;
            let installed_at = Instant::now();
            installed
                .learned
                .extend(refreshed.into_iter().map(|(address, ttl)| {
                    (address, installed_at + Duration::from_secs(u64::from(ttl)))
                }));
        }
        Ok(())
    }
}

fn read_frame(stream: &mut TcpStream) -> io::Result<Vec<u8>> {
    fn read_until(
        stream: &mut TcpStream,
        mut buffer: &mut [u8],
        deadline: Instant,
    ) -> io::Result<()> {
        while !buffer.is_empty() {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(io::Error::from(io::ErrorKind::TimedOut));
            }
            stream.set_read_timeout(Some(left))?;
            let count = stream.read(buffer)?;
            if count == 0 {
                return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
            }
            buffer = &mut buffer[count..];
        }
        Ok(())
    }
    let deadline = Instant::now() + DNS_TIMEOUT;
    let mut length = [0; 2];
    read_until(stream, &mut length, deadline)?;
    let length = usize::from(u16::from_be_bytes(length));
    let mut packet = vec![0; length];
    read_until(stream, &mut packet, deadline)?;
    Ok(packet)
}

fn write_frame(stream: &mut TcpStream, packet: &[u8]) -> io::Result<()> {
    let length = u16::try_from(packet.len()).map_err(io::Error::other)?;
    stream.write_all(&length.to_be_bytes())?;
    stream.write_all(packet)
}

fn exchange_guest_tcp(
    proxy: &DnsProxy,
    stream: &mut TcpStream,
    peer: SocketAddr,
) -> io::Result<()> {
    stream.set_write_timeout(Some(DNS_TIMEOUT))?;
    let packet = read_frame(stream)?;
    write_frame(stream, &proxy.answer(peer, &packet, true))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_and_wildcard_names_and_ipv4_uplink_scope() {
        let policy = Policy {
            policy_revision: 2,
            hosts: vec!["exact.example".into(), "*.allowed.example".into()],
            cidrs: vec!["192.0.2.2/32".into()],
            deny_all: false,
        };
        policy.validate().unwrap();
        assert!(policy.permits_name("exact.example"));
        assert!(!policy.permits_name("child.exact.example"));
        assert!(policy.permits_name("worker.allowed.example"));
        assert!(!policy.permits_name("allowed.example"));
        let nft = rules(
            "10.1.0.1".parse().unwrap(),
            "10.1.0.4".parse().unwrap(),
            &policy,
            Some(5300),
        );
        assert!(nft.contains("iifname \"p0a010004\" oifname \"df-out\" ip saddr 10.1.0.4"));
        assert!(nft.contains("ip daddr 169.254.245.1 tcp dport 53 dnat to 10.1.0.1:5300"));
        assert!(nft.contains("ip daddr 192.0.2.2/32 accept"));
        assert!(!nft.contains("hook input"));
        assert!(Prefix::parse("192.0.2.3/24").is_none());
        for blocked in ["0.0.0.0/0", "10.1.0.0/24", "198.16.0.0/12", "2001:db8::/32"] {
            let invalid = Policy {
                cidrs: vec![blocked.into()],
                ..policy.clone()
            };
            assert!(invalid.validate().is_err(), "{blocked}");
        }
    }

    #[test]
    fn public_dns_refuses_a_name_with_only_static_addresses_allowed() {
        let gateway = "10.1.0.1".parse().unwrap();
        let source = "10.1.0.4".parse().unwrap();
        let policy = Policy {
            policy_revision: 2,
            cidrs: vec!["192.0.2.0/24".into()],
            ..Default::default()
        };
        let nft = rules(gateway, source, &policy, Some(5300));
        assert!(nft.contains("ip daddr 169.254.245.1 udp dport 53 dnat to 10.1.0.1:5300"));
        assert!(!nft.contains("learned"));
        let policies = Arc::new(Mutex::new(HashMap::from([(
            source,
            Installed {
                policy,
                learned: Default::default(),
            },
        )])));
        let proxy = DnsProxy {
            namespace: File::open("/proc/self/ns/net").unwrap(),
            gateway,
            policies,
        };
        let query =
            b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x01a\x04test\x00\x00\x01\x00\x01";
        let answer = proxy.answer(SocketAddr::new(IpAddr::V4(source), 1053), query, false);
        assert_eq!(answer[3] & 0x0f, 5);
    }

    #[test]
    #[ignore = "requires CAP_SYS_ADMIN and CAP_NET_ADMIN for disposable Worker network namespaces"]
    fn kernel_installs_dns_guards_and_revokes_them_on_policy_change() {
        use crate::network::topology::PrivateRouter;

        let gateway = "10.1.0.1".parse().unwrap();
        let source = "10.1.0.4".parse().unwrap();
        let router = PrivateRouter::new(gateway, 24).unwrap();
        let namespace = File::from(router.namespace().try_clone_to_owned().unwrap());
        let firewall = Firewall::default();
        let allow = Policy {
            policy_revision: 1,
            hosts: vec!["a.test".into()],
            ..Default::default()
        };
        firewall
            .install(&namespace, gateway, source, allow, false)
            .unwrap();

        let proxy = DnsProxy {
            namespace,
            gateway,
            policies: firewall.policies.clone(),
        };
        let query =
            b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x01a\x04test\x00\x00\x01\x00\x01";
        let address = "192.0.2.10".parse().unwrap();
        let answer = dns::addresses_response(query, &[address], 1);
        proxy.learn(source, 1, &answer).unwrap();
        proxy.learn(source, 1, &answer).unwrap();
        let table = table_name(source);
        let learned = || {
            probe_json(
                router.namespace(),
                "nft",
                &["-j", "list", "set", "ip", &table, "learned"],
            )
        };
        let set = learned().unwrap().to_string();
        assert!(
            set.contains("192.0.2.10") && set.contains("\"timeout\":1,"),
            "{set}"
        );

        let deny = Policy {
            policy_revision: 2,
            deny_all: true,
            ..Default::default()
        };
        firewall
            .install(&proxy.namespace, gateway, source, deny, false)
            .unwrap();
        assert!(learned().is_err());
        assert!(proxy.learn(source, 1, &answer).is_err());
    }
}

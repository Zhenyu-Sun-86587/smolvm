//! Linux router and port namespaces for IPv4 Worker attachments.

use super::{enter_private_namespace, prepare_tap_port, PreparedTapPort, TAP_PORT_NAME};
use std::cell::Cell;
use std::fs::File;
use std::io::{self, Write};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
use std::path::Path;
use std::process::{self, Command, Stdio};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

#[path = "network_kernel.rs"]
mod kernel;
pub(crate) use kernel::{cleanup_pins, probe_json, published_port_absent, KernelProof};

#[path = "network_peer_link.rs"]
mod peer_link;
pub(crate) use peer_link::PeeringLink;

const HOST_COMMAND_TIMEOUT: Duration = Duration::from_secs(3);

#[derive(Clone, Copy)]
pub enum AttachmentMode {
    Native,
    FixedInternal {
        guest: Ipv4Addr,
        gateway: Ipv4Addr,
        prefix: u8,
    },
}

#[derive(Clone, Copy)]
pub struct PortPolicy {
    pub private_ipv4: Ipv4Addr,
    pub mac: [u8; 6],
    pub mode: AttachmentMode,
}

#[derive(Clone)]
pub struct PrivateRouter {
    namespace: Arc<File>,
    gateway: Ipv4Addr,
    mask: u32,
    dns: Option<Arc<crate::network_dns::Resolver>>,
    egress: crate::network_egress::Firewall,
    host_bound_routes: crate::host_bound::Routes,
    host_bound_relay: Option<Arc<crate::host_bound::Relay>>,
}

pub struct QuarantinedPort {
    router_link: RouterLink,
    tap: PreparedTapPort,
    guest_ipv4: Ipv4Addr,
    gateway_ipv4: Ipv4Addr,
    guest_prefix: u8,
}

struct RouterLink {
    router: PrivateRouter,
    name: String,
    address: Ipv4Addr,
    attached: bool,
    routed: Cell<bool>,
}

impl RouterLink {
    fn publish_route(&self) -> io::Result<()> {
        ip(self.router.namespace(), &format!("route replace {}/32 dev {} scope link\n",self.address,self.name))?;
        self.routed.set(true);
        Ok(())
    }

    fn withdraw_route(&self) -> io::Result<()> {
        if self.routed.get() {
            ip(self.router.namespace(), &format!("route del {}/32 dev {}\n",self.address,self.name))?;
            self.routed.set(false);
        }
        Ok(())
    }

    fn fence(&mut self) -> io::Result<()> {
        if self.attached {
            ip(
                self.router.namespace(),
                &format!("link del {}\n", self.name),
            )?;
            self.attached = false;
        }
        Ok(())
    }
}

impl Drop for RouterLink {
    fn drop(&mut self) {
        if let Err(error) = self.fence() {
            eprintln!("unable to delete private router link: {error}");
        }
    }
}

impl PrivateRouter {
    /// Create a router with loopback and managed ports only.
    pub fn new(gateway: Ipv4Addr, prefix: u8) -> io::Result<Self> {
        let mask = mask(prefix)?;
        if !gateway.is_private() {
            return Err(invalid("router gateway must be private IPv4"));
        }
        let namespace = thread::Builder::new()
            .name("prepare-network-router".to_owned())
            .spawn(|| {
                let namespace = enter_private_namespace()?;
                std::fs::write("/proc/sys/net/ipv4/ip_forward", b"1\n")?;
                Ok::<_, io::Error>(namespace)
            })?
            .join()
            .map_err(|_| io::Error::other("router preparation thread panicked"))??;
        let router = Self {
            namespace: Arc::new(namespace),
            gateway,
            mask,
            dns: None,
            egress: Default::default(),
            host_bound_routes: Default::default(),
            host_bound_relay: None,
        };
        let subnet = Ipv4Addr::from(u32::from(gateway) & mask);
        // Until an attachment is published, retransmission can wait for wake without an ICMP rejection.
        ip(
            router.namespace(),
            &format!(
                "link set lo up\naddr add {gateway}/32 dev lo\nroute add blackhole {subnet}/{prefix}\n"
            ),
        )?;
        // Register conntrack hooks for forwarded traffic and locally dialed services.
        nft(router.namespace(), "table ip sm_activity {\n\
            chain ingress { type filter hook prerouting priority filter; policy accept; ct state established counter; }\n\
            chain local { type filter hook output priority filter; policy accept; ct state established counter; }\n\
        }\n")?;
        router.apply_membership_filter(&[], &[], false)?;
        Ok(router)
    }

    pub fn namespace(&self) -> BorrowedFd<'_> {
        self.namespace.as_ref().as_fd()
    }

    pub(crate) fn apply_membership_filter(
        &self,
        internal: &[(Ipv4Addr, Ipv4Addr)],
        peered: &[(Ipv4Addr, Ipv4Addr)],
        reset_denied_tcp: bool,
    ) -> io::Result<()> {
        use std::fmt::Write as _;
        // Recreate the table atomically in this router's namespace. No
        // established-state exception is allowed in forwarding, so a
        // revoked pair stops passing packets in both directions immediately.
        let mut script = String::from(
            "add table ip sm_membership\ndelete table ip sm_membership\nadd table ip sm_membership\n\
             add chain ip sm_membership transit { type filter hook forward priority 10; policy accept; }\n",
        );
        for (name, pairs, interfaces) in [
            ("local_pairs", internal, r#"iifname "p*" oifname "p*""#),
            ("peer_pairs", peered, r#"iifname "p*" oifname "sp*""#),
        ] {
            if pairs.is_empty() {
                continue;
            }
            writeln!(script, "add set ip sm_membership {name} {{ type ipv4_addr . ipv4_addr; }}").unwrap();
            // Bounded batches keep individual Netlink messages small.
            for batch in pairs.chunks(128) {
                write!(script, "add element ip sm_membership {name} {{ ").unwrap();
                for (index, (source, target)) in batch.iter().enumerate() {
                    if index > 0 {
                        script.push_str(", ");
                    }
                    write!(script, "{source} . {target}").unwrap();
                }
                script.push_str(" }\n");
            }
            writeln!(script, "add rule ip sm_membership transit {interfaces} ip saddr . ip daddr @{name} accept").unwrap();
            if name == "peer_pairs" {
                writeln!(script, r#"add rule ip sm_membership transit iifname "sp*" oifname "p*" ip daddr . ip saddr @{name} accept"#).unwrap();
            }
        }
        // The router owns these interfaces. Other destinations follow their
        // existing path even when an operator provides an external uplink.
        for interfaces in [
            r#"iifname "p*" oifname "p*""#,
            r#"iifname "p*" oifname "sp*""#,
            r#"iifname "sp*" oifname "p*""#,
        ] {
            if reset_denied_tcp {
                writeln!(script, "add rule ip sm_membership transit {interfaces} meta l4proto tcp reject with tcp reset").unwrap();
            }
            writeln!(script, "add rule ip sm_membership transit {interfaces} drop").unwrap();
        }
        nft(self.namespace(), &script)
    }

    pub(crate) fn idle(&self) -> bool {
        Arc::strong_count(&self.namespace) == 1
    }

    pub(crate) fn apply_egress(
        &self,
        source: Ipv4Addr,
        policy: crate::network_egress::Policy,
        recovering: bool,
    ) -> io::Result<()> {
        self.egress.install(self.namespace.as_ref(), self.gateway, source, policy, recovering)
    }

    pub(crate) fn ensure_dns(&mut self, catalog: &Path, network: &str, overlay: crate::network::overlay::DnsView) -> io::Result<()> {
        if self.dns.is_none() {
            self.dns = Some(Arc::new(crate::network_dns::Resolver::start(
                self.namespace(),
                self.gateway,
                catalog,
                network,
                self.host_bound_routes.clone(),
                overlay,
            )?));
        }
        Ok(())
    }

    pub(crate) fn apply_host_bound(
        &mut self, source: Ipv4Addr, apply: crate::host_bound::Apply,
    ) -> crate::ipc::Result<()> {
        apply.validate()?;
        if !apply.hosts.is_empty() && self.host_bound_relay.is_none() {
            let start = || {
                ip(self.namespace(), &format!("addr replace {}/32 dev lo\n", crate::host_bound::ADDRESS))?;
                crate::host_bound::Relay::start(self.namespace(), self.host_bound_routes.clone())
            };
            self.host_bound_relay = Some(Arc::new(start().map_err(|_| {
                crate::ipc::Fault::new("E_HOST_BOUND_UNAVAILABLE", "could not bind the Worker host-bound router listener")
            })?));
        }
        self.host_bound_routes.set(source, apply)
    }

    pub(crate) fn remove_host_bound(&self, source: Ipv4Addr) {
        self.host_bound_routes.remove(source);
    }

    /// Connect a TAP through private Linux namespaces. The guest-facing link
    /// stays down and its ingress chain independently drops every packet.
    pub fn prepare(&self, policy: PortPolicy) -> io::Result<QuarantinedPort> {
        let private = u32::from(policy.private_ipv4);
        let gate = u32::from(self.gateway);
        if !policy.private_ipv4.is_private()
            || private == gate
            || private & self.mask != gate & self.mask
            || private & !self.mask == 0
            || private & !self.mask == !self.mask
            || policy.mac == [0; 6]
            || policy.mac[0] & 1 != 0
        {
            return Err(invalid(
                "invalid private address or guest MAC for this router",
            ));
        }
        let (guest_ipv4, gateway_ipv4, guest_prefix) = match policy.mode {
            AttachmentMode::Native => (policy.private_ipv4, self.gateway, 32),
            AttachmentMode::FixedInternal {
                guest,
                gateway,
                prefix,
            } => {
                let guest_mask = mask(prefix)?;
                let guest_subnet = u32::from(guest) & guest_mask;
                let overlap_mask = guest_mask & self.mask;
                if !guest.is_private()
                    || !gateway.is_private()
                    || guest == gateway
                    || guest_subnet != u32::from(gateway) & guest_mask
                    || [guest, gateway].into_iter().any(|ip| {
                        let host = u32::from(ip) & !guest_mask;
                        host == 0 || host == !guest_mask
                    })
                    || guest_subnet & overlap_mask == gate & overlap_mask
                {
                    return Err(invalid(
                        "fixed guest subnet or gateway conflicts with the router",
                    ));
                }
                (guest, gateway, prefix)
            }
        };

        let tap = prepare_tap_port()?;
        let port = tap.namespace();
        let mac = policy.mac.map(|byte| format!("{byte:02x}")).join(":");
        nft(port, &format!(
            "add table netdev tapguard\n\
             add chain netdev tapguard ingress {{ type filter hook ingress device \"{TAP_PORT_NAME}\" priority -300; policy drop; }}\n\
             add chain netdev tapguard identity\n\
             add rule netdev tapguard identity ether saddr {mac} ip saddr {guest_ipv4} counter accept\n\
             add rule netdev tapguard identity ether saddr {mac} arp saddr ether {mac} arp saddr ip {guest_ipv4} counter accept\n\
             add rule netdev tapguard identity counter drop\n"
        ))?;
        let link = format!("p{private:08x}");
        let target = namespace_path(port);
        ip(
            self.namespace(),
            &format!("link add {link} type veth peer name up0 netns {target}\n"),
        )?;
        let router_link = RouterLink {
            router: self.clone(),
            name: link.clone(),
            address: policy.private_ipv4,
            attached: true,
            routed: Cell::new(false),
        };
        ip(
            self.namespace(),
            &format!("link set {link} up\n"),
        )?;
        match policy.mode {
            AttachmentMode::Native => {
                command(
                    self.namespace(),
                    "sysctl",
                    &["-q", "-w", &format!("net.ipv4.conf.{link}.proxy_arp=1")],
                    None,
                )?;
                ip(
                    port,
                    &format!(
                        "link add br0 type bridge\n\
                     link set br0 up\n\
                     link set {TAP_PORT_NAME} master br0\n\
                     link set up0 master br0\n\
                     link set up0 up\n"
                    ),
                )?;
            }
            AttachmentMode::FixedInternal {
                guest,
                gateway,
                prefix,
            } => {
                command(port, "sysctl", &["-q", "-w", "net.ipv4.ip_forward=1"], None)?;
                ip(
                    port,
                    &format!(
                        "link set lo up\n\
                     link set up0 up\n\
                     addr add {}/32 dev lo\n\
                     route add {}/32 dev up0 scope link\n\
                     route add default via {} dev up0\n\
                     addr add {gateway}/{prefix} dev {TAP_PORT_NAME}\n",
                        policy.private_ipv4, self.gateway, self.gateway
                    ),
                )?;
                nft(
                    port,
                    &format!(
                        "add table ip fixed\n\
                         add chain ip fixed prerouting {{ type nat hook prerouting priority dstnat; policy accept; }}\n\
                         add chain ip fixed postrouting {{ type nat hook postrouting priority srcnat; policy accept; }}\n\
                         add rule ip fixed prerouting iifname \"{TAP_PORT_NAME}\" ip daddr {gateway} udp dport 53 dnat to {}\n\
                         add rule ip fixed prerouting ip daddr {} dnat to {guest}\n\
                         add rule ip fixed postrouting oifname \"up0\" ip saddr {guest} snat to {}\n\
                         add rule ip fixed postrouting iifname \"{TAP_PORT_NAME}\" oifname \"{TAP_PORT_NAME}\" ip daddr {guest} snat to {gateway}\n",
                        self.gateway, policy.private_ipv4, policy.private_ipv4
                    ),
                )?;
            }
        }
        Ok(QuarantinedPort {
            router_link,
            tap,
            guest_ipv4,
            gateway_ipv4,
            guest_prefix,
        })
    }
}

impl QuarantinedPort {
    pub(crate) fn forward_wake_datagram(
        &self,
        datagram: crate::packet_wake::Datagram,
    ) -> io::Result<()> {
        let router = self.router_link.router.clone();
        thread::Builder::new()
            .name("forward-wake-datagram".into())
            .spawn(move || {
                if unsafe { libc::setns(router.namespace().as_raw_fd(), libc::CLONE_NEWNET) } != 0 {
                    return Err(io::Error::last_os_error());
                }
                datagram.forward()
            })?
            .join()
            .map_err(|_| io::Error::other("private datagram sender panicked"))?
    }

    pub(crate) fn observe_ingress(&self) -> io::Result<OwnedFd> {
        let router = self.router_link.router.clone();
        let interface = std::ffi::CString::new(self.router_link.name.as_str())?;
        thread::Builder::new()
            .name("observe-private-packet-wake".into())
            .spawn(move || {
                if unsafe { libc::setns(router.namespace().as_raw_fd(), libc::CLONE_NEWNET) } != 0 {
                    return Err(io::Error::last_os_error());
                }
                crate::packet_wake::open_ingress(&interface)
            })?
            .join()
            .map_err(|_| io::Error::other("private packet observer panicked"))?
    }

    pub(crate) fn activity(&self,address:Ipv4Addr)->io::Result<(u64,u64)> {
        let router=self.router_link.router.clone();
        thread::Builder::new().name("observe-network-connections".into()).spawn(move||{
            if unsafe{libc::setns(router.namespace().as_raw_fd(),libc::CLONE_NEWNET)}!=0{return Err(io::Error::last_os_error())}
            crate::conntrack::counts(address)
        })?.join().map_err(|_|io::Error::other("connection collector panicked"))?
    }
    /// Start a nonblocking connection in the private router namespace, using
    /// the attachment's routed address. The receiver owns connection polling.
    pub(crate) fn dial(&self, address: SocketAddrV4, kind: socket2::Type) -> io::Result<OwnedFd> {
        let router = self.router_link.router.clone();
        thread::Builder::new()
            .name("dial-network-attachment".to_owned())
            .spawn(move || {
                // Only this short-lived thread enters the Worker network domain.
                if unsafe { libc::setns(router.namespace().as_raw_fd(), libc::CLONE_NEWNET) } != 0 {
                    return Err(io::Error::last_os_error());
                }
                let socket = socket2::Socket::new(socket2::Domain::IPV4, kind, None)?;
                socket.set_nonblocking(true)?;
                match socket.connect(&address.into()) {
                    Ok(()) => Ok(socket.into()),
                    Err(error) if error.raw_os_error() == Some(libc::EINPROGRESS) => {
                        Ok(socket.into())
                    }
                    Err(error) => Err(error),
                }
            })?
            .join()
            .map_err(|_| io::Error::other("attachment dialer panicked"))?
    }

    /// Install the exact prepared identity policy while the TAP is still down.
    pub(crate) fn arm_identity(&self) -> io::Result<()> {
        self.close_identity()?;
        nft(
            self.namespace(),
            "flush chain netdev tapguard ingress\nadd rule netdev tapguard ingress jump identity\n",
        )
    }

    /// Publish the link only after the private Guest authority reported release.
    pub(crate) fn publish_identity(&self) -> io::Result<()> {
        ip(self.namespace(), &format!("link set {TAP_PORT_NAME} up\n"))?;
        self.router_link.publish_route()
    }

    pub(crate) fn close_identity(&self) -> io::Result<()> {
        let down = ip(
            self.namespace(),
            &format!("link set {TAP_PORT_NAME} down\n"),
        );
        let route = self.router_link.withdraw_route();
        down.and(route)
    }

    /// Disconnect the host route before a released address can be reused.
    pub fn fence(&mut self) -> io::Result<()> {
        self.close_identity()?;
        self.router_link.fence()
    }

    pub fn namespace(&self) -> BorrowedFd<'_> {
        self.tap.namespace()
    }

    pub fn tap(&self) -> BorrowedFd<'_> {
        self.tap.tap()
    }

    pub fn guest_ipv4(&self) -> (Ipv4Addr, u8, Ipv4Addr) {
        (self.guest_ipv4, self.guest_prefix, self.gateway_ipv4)
    }
}

fn invalid(reason: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, reason)
}

fn mask(prefix: u8) -> io::Result<u32> {
    if !(1..=30).contains(&prefix) {
        return Err(invalid("IPv4 subnet needs a prefix between /1 and /30"));
    }
    Ok(u32::MAX << (32 - prefix))
}

pub(crate) fn namespace_path(namespace: BorrowedFd<'_>) -> String {
    format!("/proc/{}/fd/{}", process::id(), namespace.as_raw_fd())
}

pub(crate) fn ip(namespace: BorrowedFd<'_>, script: &str) -> io::Result<()> {
    command(namespace, "ip", &["-batch", "-"], Some(script))
}

pub(crate) fn nft(namespace: BorrowedFd<'_>, script: &str) -> io::Result<()> {
    command(namespace, "nft", &["-f", "-"], Some(script))
}

pub(crate) fn command(
    namespace: BorrowedFd<'_>,
    program: &str,
    args: &[&str],
    input: Option<&str>,
) -> io::Result<()> {
    run_command(namespace, program, args, input, Stdio::null())
}

fn run_command(
    namespace: BorrowedFd<'_>,
    program: &str,
    args: &[&str],
    input: Option<&str>,
    stdout: Stdio,
) -> io::Result<()> {
    let mut child = Command::new("nsenter")
        .arg(format!("--net={}", namespace_path(namespace)))
        .arg("--")
        .arg(program)
        .args(args)
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(stdout)
        .stderr(Stdio::piped())
        .spawn()?;
    let result = (|| {
        if let Some(data) = input {
            child
                .stdin
                .take()
                .expect("piped stdin")
                .write_all(data.as_bytes())?;
        }
        let deadline = Instant::now() + HOST_COMMAND_TIMEOUT;
        // SAFETY: pidfd_open takes a child pid and 0 flags, returning a new fd or -1.
        let pidfd = {
            use std::os::fd::FromRawFd;
            let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, child.id() as libc::pid_t, 0 as libc::c_uint) };
            (raw >= 0).then(|| unsafe { OwnedFd::from_raw_fd(raw as libc::c_int) })
        };
        while child.try_wait()?.is_none() {
            let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("{program} did not complete"),
                ));
            };
            if let Some(ref fd) = pidfd {
                let mut pfd = libc::pollfd {
                    fd: fd.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                };
                let wait_ms = remaining
                    .as_nanos()
                    .div_ceil(1_000_000)
                    .clamp(1, i32::MAX as u128) as libc::c_int;
                // SAFETY: pfd is a valid single pollfd entry for the duration of poll.
                let rc = unsafe { libc::poll(&mut pfd, 1, wait_ms) };
                if rc >= 0 || io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                    continue;
                }
            }
            let wait_ms = remaining
                .min(Duration::from_millis(10))
                .as_millis()
                .clamp(1, i32::MAX as u128) as libc::c_int;
            // SAFETY: null pollfd with 0 count sleeps for at most wait_ms.
            unsafe { libc::poll(std::ptr::null_mut(), 0, wait_ms) };
        }
        Ok(())
    })();
    if let Err(error) = result {
        let _ = child.kill();
        let _ = child.wait();
        return Err(error);
    }
    let output = child.wait_with_output()?;
    if !output.status.success() {
        return Err(io::Error::other(format!(
            "{program} {}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn inspect(namespace: BorrowedFd<'_>, tool: &str, args: &[&str]) -> std::process::Output {
        Command::new("nsenter")
            .arg(format!("--net={}", namespace_path(namespace)))
            .args(["--", tool])
            .args(args)
            .output()
            .unwrap()
    }

    fn fixture_guest(router: &PrivateRouter, link: &str, address: Ipv4Addr) -> File {
        let ns = thread::spawn(enter_private_namespace).join().unwrap().unwrap();
        let target = namespace_path(ns.as_fd());
        ip(router.namespace(), &format!(
            "link add {link} type veth peer name eth0 netns {target}\n\
             link set {link} up\nroute add {address}/32 dev {link} scope link\n"
        )).unwrap();
        ip(ns.as_fd(), &format!(
            "link set lo up\nlink set eth0 up\naddr add {address}/32 dev eth0\n\
             route add default via {} dev eth0 onlink\n", router.gateway,
        )).unwrap();
        ns
    }

    fn inside<T: Send>(ns: BorrowedFd<'_>, operation: impl FnOnce() -> T + Send) -> T {
        thread::scope(|threads| threads.spawn(move || {
            assert_eq!(unsafe { libc::setns(ns.as_raw_fd(), libc::CLONE_NEWNET) }, 0);
            operation()
        }).join().unwrap())
    }

    #[test]
    #[ignore = "requires isolated Linux router, iproute2 and nft privileges"]
    fn worker_revokes_established_private_packets_and_scopes_host_bound_relay() {
        use std::io::Read;
        use std::net::{TcpListener, TcpStream};

        let router_ip = Ipv4Addr::new(10, 78, 0, 1);
        let source = Ipv4Addr::new(10, 78, 0, 2);
        let target = Ipv4Addr::new(10, 78, 0, 3);
        let mut router = PrivateRouter::new(router_ip, 29).unwrap();
        let left = fixture_guest(&router, "pfixture1", source);
        let right = fixture_guest(&router, "pfixture2", target);
        let service = inside(right.as_fd(), || TcpListener::bind((target, 0)).unwrap());
        router.apply_membership_filter(&[(source, target), (target, source)], &[], true).unwrap();
        let service_address = service.local_addr().unwrap();
        let mut client = inside(left.as_fd(), || TcpStream::connect_timeout(&service_address, Duration::from_secs(2))).unwrap();
        let (mut backend, _) = service.accept().unwrap();
        client.write_all(b"Y").unwrap();
        let mut one = [0];
        backend.read_exact(&mut one).unwrap();
        assert_eq!(one, *b"Y");

        router.apply_membership_filter(&[], &[], true).unwrap();
        client.write_all(b"N").unwrap();
        client.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
        let failed = client.read(&mut one).unwrap_err();
        assert_eq!(failed.kind(), io::ErrorKind::ConnectionReset);
        backend.set_read_timeout(Some(Duration::from_millis(100))).unwrap();
        assert!(matches!(backend.read(&mut one).unwrap_err().kind(),
            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut));

        let origin = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let unused = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let origin_port = origin.local_addr().unwrap().port();
        router.apply_host_bound(source, crate::host_bound::Apply {
            catalog_revision: 1, machine_revision: 1, hosts: vec!["selected.example".into()],
            http_port: unused.local_addr().unwrap().port(), https_port: origin_port,
            token: "42".repeat(32), lease_seconds: 900,
        }).unwrap();
        let fixture_address = std::net::SocketAddr::from((crate::host_bound::ADDRESS, 443));
        let mut selected = inside(left.as_fd(), || TcpStream::connect_timeout(&fixture_address, Duration::from_secs(2))).unwrap();
        selected.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
        let (mut scoped, _) = origin.accept().unwrap();
        scoped.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
        let mut token = [0; 32];
        scoped.read_exact(&mut token).unwrap();
        assert_eq!(token, [0x42; 32]);
        scoped.write_all(b"S").unwrap();
        selected.read_exact(&mut one).unwrap();
        assert_eq!(one, *b"S");

        let mut neighbor = inside(right.as_fd(), || TcpStream::connect_timeout(&fixture_address, Duration::from_secs(2))).unwrap();
        neighbor.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
        assert_eq!(neighbor.read(&mut one).unwrap(), 0);
        router.remove_host_bound(source);
        assert_eq!(selected.read(&mut one).unwrap(), 0);
    }

    #[test]
    #[ignore = "requires Linux network privileges, iproute2, nft and /dev/net/tun"]
    fn worker_prepare_keeps_both_modes_quarantined_and_scoped() {
        let host = std::fs::read_link("/proc/thread-self/ns/net").unwrap();
        let gateway = "10.77.0.1".parse().unwrap();
        let native = PrivateRouter::new(gateway, 29).unwrap();
        let fixed = PrivateRouter::new(gateway, 29).unwrap();
        let private_ipv4 = "10.77.0.2".parse().unwrap();
        let first = native
            .prepare(PortPolicy {
                private_ipv4,
                mac: [2, 0, 0, 0, 0, 2],
                mode: AttachmentMode::Native,
            })
            .unwrap();
        let second = fixed
            .prepare(PortPolicy {
                private_ipv4,
                mac: [2, 0, 0, 0, 0, 2],
                mode: AttachmentMode::FixedInternal {
                    guest: "192.168.70.2".parse().unwrap(),
                    gateway: "192.168.70.1".parse().unwrap(),
                    prefix: 30,
                },
            })
            .unwrap();
        assert_eq!(first.guest_ipv4(), (private_ipv4, 32, gateway));
        assert_eq!(
            second.guest_ipv4().0,
            "192.168.70.2".parse::<Ipv4Addr>().unwrap()
        );
        let address = private_ipv4.to_string();
        for (router, port) in [(&native, &first), (&fixed, &second)] {
            let link = inspect(
                port.namespace(),
                "ip",
                &["-j", "link", "show", "dev", TAP_PORT_NAME],
            );
            assert!(link.status.success());
            let device: serde_json::Value = serde_json::from_slice(&link.stdout).unwrap();
            assert!(!device[0]["flags"]
                .as_array()
                .unwrap()
                .iter()
                .any(|flag| flag == "UP"));
            let guard = inspect(
                port.namespace(),
                "nft",
                &["list", "table", "netdev", "tapguard"],
            );
            assert!(guard.status.success());
            let guard = String::from_utf8(guard.stdout).unwrap();
            assert!(guard.contains("policy drop"));
            assert!(guard.contains("arp saddr ether"));
            assert!(!guard.contains("jump identity"));
            assert!(!inspect(router.namespace(), "ip", &["route", "get", &address])
                .status
                .success());

            port.arm_identity().unwrap();
            assert!(!inspect(router.namespace(), "ip", &["route", "get", &address])
                .status
                .success());
            port.publish_identity().unwrap();
            assert!(inspect(router.namespace(), "ip", &["route", "get", &address])
                .status
                .success());
            let link = inspect(
                port.namespace(),
                "ip",
                &["-j", "link", "show", "dev", TAP_PORT_NAME],
            );
            assert!(link.status.success());
            let device: serde_json::Value = serde_json::from_slice(&link.stdout).unwrap();
            assert!(
                device[0]["flags"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|flag| flag == "UP"),
                "{device}"
            );
            port.close_identity().unwrap();
            assert!(!inspect(router.namespace(), "ip", &["route", "get", &address])
                .status
                .success());
        }
        assert_eq!(
            std::fs::read_link("/proc/thread-self/ns/net").unwrap(),
            host
        );

        second.arm_identity().unwrap();
        second.publish_identity().unwrap();
        drop(first);
        assert!(
            !inspect(native.namespace(), "ip", &["route", "get", &address])
                .status
                .success()
        );
        assert!(
            inspect(fixed.namespace(), "ip", &["route", "get", &address])
                .status
                .success()
        );
    }
}

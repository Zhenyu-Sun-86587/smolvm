//! Observe and drive the live VMM over a process-authenticated native socket.
use crate::catalog::{Catalog, Execution};
use crate::ipc::{self, Fault, Result};
use crate::worker::{observe_pid, pid_exited, pid_start, verify_executable};
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use socket2::{Domain, SockAddr, Socket, Type};
use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::fd::OwnedFd;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Binding {
    pub control_socket: PathBuf,
}

pub(crate) struct Endpoint {
    path: PathBuf,
    pid: i32,
    uid: u32,
    start: i64,
    dev: u64,
    ino: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct PrecopyCoverage {
    pub supported: bool,
    #[serde(default)]
    pub blocker: Option<String>,
    #[serde(default)]
    pub manual_protect_available: bool,
    #[serde(default)]
    pub page_size: usize,
    #[serde(default)]
    pub chunk_size: usize,
    #[serde(default)]
    pub total_ram_bytes: u64,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct VmmPrecopyRegion {
    pub gpa: u64,
    pub length: u64,
}

#[allow(dead_code)]
#[derive(Clone, Debug, Deserialize)]
pub(crate) struct VmmPrecopyStart {
    pub protocol: String,
    pub session: u32,
    pub hold_token: String,
    pub manual_protect: bool,
    pub page_size: usize,
    pub chunk_size: usize,
    pub total_ram_bytes: u64,
    pub total_chunks: usize,
    pub regions: Vec<VmmPrecopyRegion>,
}

#[allow(dead_code)]
#[derive(Clone, Debug, Deserialize)]
pub(crate) struct VmmPrecopyRoundHeader {
    pub protocol: String,
    pub session: u32,
    pub hold_token: String,
    pub round: u32,
    pub manual_protect: bool,
    pub tainted: bool,
    #[serde(default)]
    pub taint_reason: Option<String>,
    pub regions: Vec<VmmPrecopyRegion>,
    pub total_ram_bytes: u64,
    pub chunk_size: usize,
    pub total_chunks: usize,
    pub kvm_dirty_pages: u64,
    pub userspace_dirty_pages: u64,
    pub combined_dirty_pages: u64,
    pub repeated_dirty_pages: u64,
    pub dirty_chunks_this_round: usize,
    pub data_chunks: Vec<usize>,
    pub zero_chunks: Vec<usize>,
    pub remaining_pending_chunks: usize,
    pub payload_bytes: usize,
    pub harvest_us: u64,
    pub read_us: u64,
    #[serde(default)]
    pub arm_ioctl_us: u64,
    #[serde(default)]
    pub extent_scan_us: u64,
    #[serde(default)]
    pub ram_copy_us: u64,
    #[serde(default)]
    pub arming_slots: u64,
}

#[derive(Serialize, Deserialize)]
pub(crate) struct Inventory {
    protocol: String,
    pub source_disposition: String,
    pub last_session: u32,
    pub guest_gate: String,
    pub measured_helper: bool,
    #[serde(default)]
    pub stop_barrier: bool,
    #[serde(default)]
    pub standby_blocker: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_fork_profile: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_relay_fork: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub separate_native_standby_scope: Option<bool>,
    #[serde(default)]
    pub target_event_v1: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub amd_migration_cpu: Option<[u8; 32]>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ram_precopy_dirty_epoch_v1: Option<PrecopyCoverage>,
    #[serde(default)]
    pub ram_regions: Vec<VmmPrecopyRegion>,
    pub devices: Vec<Value>,
}

fn unavailable(error: impl std::fmt::Display) -> Fault {
    Fault::new(
        "E_NATIVE_UNAVAILABLE",
        format!("native VMM control: {error}"),
    )
}
fn stale() -> Fault {
    Fault::new(
        "E_STALE_EXECUTION",
        "native control no longer belongs to the registered VMM",
    )
}

impl Endpoint {
    #[cfg(test)]
    pub(crate) fn test_current_process(path: PathBuf) -> Self {
        let pid = std::process::id() as i32;
        let meta = fs::metadata("/proc/self/exe").unwrap();
        Self { path, pid, uid: unsafe { libc::geteuid() }, start: pid_start(pid).unwrap(),
            dev: meta.dev(), ino: meta.ino() }
    }

    pub fn bind(
        catalog: &Catalog,
        execution: &Execution,
        path: &Path,
        boot: &str,
        pidfd: &OwnedFd,
    ) -> Result<Inventory> {
        if execution.host_boot_id != boot || execution.phase != "registered" || !path.is_absolute()
        {
            return Err(stale());
        }
        // Pin the actual running executable before accepting this path. The
        // kernel supplies the server credentials separately on every connect.
        let start = execution.pid_start_time;
        let (dev, ino) = verify_executable(execution.pid, start, pidfd, &catalog.bundle(&execution.bundle_digest)?)?;
        let endpoint = Self {
            path: path.into(),
            pid: execution.pid,
            uid: execution.uid,
            start,
            dev,
            ino,
        };
        let inventory = endpoint.inventory()?;
        let profile: Option<Option<String>> = catalog.db.query_row(
            "SELECT json_extract(spec_json,'$.memory_fork_profile') FROM managed_launches WHERE operation_id=?",
            [&execution.last_operation_id], |row| row.get(0),
        ).optional()?;
        if profile.is_some_and(|wanted| wanted != inventory.memory_fork_profile) {
            return Err(Fault::new("E_FENCE_UNPROVEN", "running VMM RAM profile differs from its managed launch"));
        }
        let path = path
            .to_str()
            .ok_or_else(|| Fault::invalid("native control path must be UTF-8"))?;
        let changed=catalog.db.execute("INSERT INTO native_endpoints(incarnation_id,control_socket,executable_dev,executable_ino)
            VALUES(?,?,?,?) ON CONFLICT(incarnation_id) DO UPDATE SET control_socket=excluded.control_socket
            WHERE control_socket=excluded.control_socket AND executable_dev=excluded.executable_dev AND executable_ino=excluded.executable_ino",
            params![execution.incarnation_id,path,endpoint.dev as i64,endpoint.ino as i64])?;
        if changed == 0 {
            return Err(Fault::new(
                "E_IDEMPOTENCY_CONFLICT",
                "native VMM endpoint already bound",
            ));
        }
        Ok(inventory)
    }
    pub fn load(db: &rusqlite::Connection, incarnation: &str, boot: &str) -> Result<Self> {
        Self::load_phase(db, incarnation, boot, "registered")
    }
    fn load_phase(
        db: &rusqlite::Connection,
        incarnation: &str,
        boot: &str,
        phase: &str,
    ) -> Result<Self> {
        db.query_row(
            "SELECT c.control_socket,e.pid,e.uid,e.pid_start_time,c.executable_dev,c.executable_ino
            FROM native_endpoints c JOIN executions e USING(incarnation_id)
            JOIN instance_bindings b ON b.route_id=e.route_id AND b.instance_id=e.instance_id
              AND b.incarnation_id=e.incarnation_id AND b.execution_epoch=e.execution_epoch
            WHERE e.incarnation_id=? AND e.host_boot_id=? AND e.phase=?",
            params![incarnation, boot, phase],
            |r| {
                Ok(Self {
                    path: PathBuf::from(r.get::<_, String>(0)?),
                    pid: r.get(1)?,
                    uid: r.get(2)?,
                    start: r.get(3)?,
                    dev: r.get::<_, i64>(4)? as u64,
                    ino: r.get::<_, i64>(5)? as u64,
                })
            },
        )
        .optional()?
        .ok_or_else(|| {
            Fault::new(
                "E_NATIVE_UNBOUND",
                "current execution has no reconciled native endpoint",
            )
        })
    }
    pub(crate) fn recovery_peer(
        db: &rusqlite::Connection,
        id: &str,
        boot: &str,
    ) -> Result<libc::ucred> {
        let endpoint = Self::load_phase(db, id, boot, "unknown")?;
        let (socket, _pidfd) = endpoint.connect()?;
        ipc::peer(&socket).map_err(unavailable)
    }
    pub(crate) fn connect(&self) -> Result<(Socket, OwnedFd)> {
        self.connect_path(&self.path)
    }
    fn connect_path(&self, path: &Path) -> Result<(Socket, OwnedFd)> {
        let (start, pidfd) = observe_pid(self.pid)?;
        if start != self.start {
            return Err(stale());
        }
        let socket = Socket::new(Domain::UNIX, Type::STREAM, None).map_err(unavailable)?;
        socket
            .connect_timeout(
                &SockAddr::unix(path).map_err(unavailable)?,
                Duration::from_secs(2),
            )
            .map_err(unavailable)?;
        ipc::set_timeout(&socket).map_err(unavailable)?;
        let peer = ipc::peer(&socket).map_err(unavailable)?;
        let meta = fs::metadata(format!("/proc/{}/exe", self.pid)).map_err(unavailable)?;
        if peer.pid != self.pid
            || peer.uid != self.uid
            || meta.dev() != self.dev
            || meta.ino() != self.ino
            || pid_start(self.pid).ok() != Some(self.start)
            || pid_exited(&pidfd).map_err(unavailable)?
        {
            return Err(stale());
        }
        Ok((socket, pidfd))
    }
    pub(crate) fn connect_guest_agent(&self) -> Result<OwnedFd> {
        if self.inventory()?.source_disposition != "RUNNING" {
            return Err(Fault::new(
                "E_STATE_CONFLICT",
                "Guest management requires a running execution",
            ));
        }
        let path = self.path.with_file_name("agent.sock");
        let (socket, _pidfd) = self.connect_path(&path)?;
        Ok(socket.into())
    }
    pub fn command(&self, line: &str) -> Result<String> {
        self.command_with_timeout(line, Duration::from_secs(2))
    }
    pub(crate) fn command_with_timeout(&self, line: &str, timeout: Duration) -> Result<String> {
        let (socket, pidfd) = self.connect()?;
        socket.set_read_timeout(Some(timeout)).map_err(unavailable)?;
        let mut stream = std::os::unix::net::UnixStream::from(OwnedFd::from(socket));
        writeln!(stream, "{line}").map_err(unavailable)?;
        let mut response = String::new();
        let mut reader = BufReader::new(stream).take(65537);
        reader.read_line(&mut response).map_err(unavailable)?;
        if !response.ends_with('\n') || response.len() > 65536 {
            return Err(unavailable("incomplete or oversized reply"));
        }
        if pid_exited(&pidfd).map_err(unavailable)? {
            return Err(stale());
        }
        let answer = response.trim_end();
        if let Some(detail) = answer.strip_prefix("ERR ") {
            return Err(Fault::new(
                "E_NATIVE_REFUSED",
                detail.chars().take(384).collect::<String>(),
            ));
        }
        answer
            .strip_prefix("OK ")
            .map(str::to_owned)
            .ok_or_else(|| unavailable("invalid native response"))
    }
    pub fn inventory(&self) -> Result<Inventory> {
        let result: Inventory = serde_json::from_str(&self.command("CAPTURE_INVENTORY")?)
            .map_err(|_| unavailable("unrecognized native inventory format"))?;
        if result.protocol != "CaptureControl/1" || result.devices.is_empty() {
            return Err(unavailable("incomplete native inventory"));
        }
        Ok(result)
    }

    pub(crate) fn hotplug_attach(
        &self,
        offer_json: &str,
        descriptors: &[OwnedFd],
    ) -> Result<String> {
        let (socket, pidfd) = self.connect()?;
        socket
            .set_read_timeout(Some(Duration::from_secs(10)))
            .map_err(unavailable)?;
        let line = format!("BLOCK_HOTPLUG_ATTACH {offer_json}\n");
        ipc::send(&socket, line.as_bytes()).map_err(unavailable)?;
        ipc::send_packet(&socket, b"F", descriptors).map_err(unavailable)?;
        let stream = std::os::unix::net::UnixStream::from(OwnedFd::from(socket));
        let mut response = String::new();
        let mut reader = BufReader::new(stream).take(65537);
        reader.read_line(&mut response).map_err(unavailable)?;
        if !response.ends_with('\n') || response.len() > 65536 {
            return Err(unavailable("incomplete or oversized reply"));
        }
        if pid_exited(&pidfd).map_err(unavailable)? {
            return Err(stale());
        }
        let answer = response.trim_end();
        if let Some(detail) = answer.strip_prefix("ERR ") {
            return Err(Fault::new(
                "E_NATIVE_REFUSED",
                detail.chars().take(384).collect::<String>(),
            ));
        }
        answer
            .strip_prefix("OK ")
            .map(str::to_owned)
            .ok_or_else(|| unavailable("invalid native response"))
    }

    pub(crate) fn precopy_start(&self, session: u32, hold_token: &str) -> Result<VmmPrecopyStart> {
        let raw = self.command_with_timeout(
            &format!("PRECOPY_START {session} {hold_token}"),
            Duration::from_secs(5),
        )?;
        let parsed: VmmPrecopyStart = serde_json::from_str(&raw)
            .map_err(|_| unavailable("malformed native PRECOPY_START reply"))?;
        if parsed.protocol != "PrecopyControl/1"
            || parsed.session != session
            || parsed.hold_token != hold_token
            || parsed.chunk_size != 1024 * 1024
        {
            return Err(unavailable("unexpected native PRECOPY_START scope"));
        }
        Ok(parsed)
    }

    pub(crate) fn precopy_abort(&self, session: Option<(u32, &str)>) -> Result<()> {
        let cmd = match session {
            Some((s, tok)) => format!("PRECOPY_ABORT {s} {tok}"),
            None => "PRECOPY_ABORT".to_string(),
        };
        let _ = self.command_with_timeout(&cmd, Duration::from_secs(2))?;
        Ok(())
    }

    pub(crate) fn precopy_read_round(
        &self,
        session: u32,
        hold_token: &str,
        round: u32,
        max_bytes: usize,
    ) -> Result<(VmmPrecopyRoundHeader, Vec<u8>)> {
        let (socket, pidfd) = self.connect()?;
        socket
            .set_read_timeout(Some(Duration::from_secs(15)))
            .map_err(unavailable)?;
        let mut stream = std::os::unix::net::UnixStream::from(OwnedFd::from(socket));
        let cmd = format!("PRECOPY_READ_ROUND {session} {hold_token} {round} {max_bytes}");
        let header_val = crate::statepoint_capture::control_reply(&stream, &cmd)?;
        let header: VmmPrecopyRoundHeader = serde_json::from_value(header_val)
            .map_err(|_| unavailable("malformed native PRECOPY_READ_ROUND header"))?;
        if header.protocol != "PrecopyControl/1"
            || header.session != session
            || header.hold_token != hold_token
            || header.round != round
            || header.payload_bytes > max_bytes.saturating_add(1024 * 1024)
        {
            return Err(unavailable("invalid native PRECOPY_READ_ROUND scope or length"));
        }
        let mut payload = vec![0u8; header.payload_bytes];
        if !payload.is_empty() {
            stream.read_exact(&mut payload).map_err(unavailable)?;
        }
        if pid_exited(&pidfd).map_err(unavailable)? {
            return Err(stale());
        }
        Ok((header, payload))
    }

    pub(crate) fn recover_descriptors(
        &self,
        kind: &str,
        identities: &[(u64, u64, u64)],
    ) -> Result<Option<Vec<OwnedFd>>> {
        let mut descriptors = Vec::with_capacity(identities.len());
        for group in identities.chunks(32) {
            let (socket, pidfd) = self.connect()?;
            let stream = std::os::unix::net::UnixStream::from(OwnedFd::from(socket));
            let list = serde_json::to_string(group).map_err(unavailable)?;
            let header = crate::statepoint_capture::control_reply(
                &stream,
                &format!("CAPTURE_RECOVER_FDS {kind} {list}"),
            )?;
            let count = header["fd_count"].as_u64();
            if header["protocol"] != "CaptureRecovery/1"
                || !count.is_some_and(|count| count == 0 || count == group.len() as u64)
            {
                return Err(unavailable("invalid native descriptor recovery receipt"));
            }
            if count == Some(0) {
                if pid_exited(&pidfd).map_err(unavailable)? {
                    return Err(stale());
                }
                return Ok(None);
            }
            let socket = Socket::from(OwnedFd::from(stream));
            for _ in group {
                let packet = ipc::receive_packet_with_limit(&socket, 1)?;
                if packet.body != b"F" || packet.descriptors.len() != 1 {
                    return Err(unavailable("incomplete native recovery descriptor"));
                }
                descriptors.extend(packet.descriptors);
            }
            if pid_exited(&pidfd).map_err(unavailable)? {
                return Err(stale());
            }
        }
        Ok(Some(descriptors))
    }
}

pub(crate) fn actor_db(path: &Path) -> io::Result<rusqlite::Connection> {
    let db = rusqlite::Connection::open_with_flags(
        path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )
    .map_err(io::Error::other)?;
    db.busy_timeout(Duration::from_secs(2))
        .map_err(io::Error::other)?;
    db.execute_batch("PRAGMA foreign_keys=ON; PRAGMA synchronous=NORMAL")
        .map_err(io::Error::other)?;
    Ok(db)
}

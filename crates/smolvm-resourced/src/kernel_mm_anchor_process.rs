//! Single-purpose process that holds one immutable kernel CoW RAM mapping.

use super::kernel_mm_anchor::{command_address, in_scope, Init, ANCHOR_UID};
use crate::ipc;
use sha2::{Digest, Sha256};
use smolvm_runtime_protocol::kernel_cow::{packed_size, Region};
use socket2::{Domain, Socket, Type};
use std::ffi::CString;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

type Import = unsafe extern "C" fn(libc::c_int, *const Region, usize, u32, u32) -> i32;
type Export = unsafe extern "C" fn(libc::c_int) -> i32;
type ExportRange = unsafe extern "C" fn(libc::c_int, u64, u64) -> i32;

fn invalid(reason: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason)
}

fn trusted_file(root: &Path, relative: &str) -> io::Result<(PathBuf, File)> {
    let path = root.join(relative).canonicalize()?;
    if !path.starts_with(root) {
        return Err(invalid("kernel CoW library is outside its runtime bundle"));
    }
    for parent in path.ancestors().skip(1) {
        let meta = fs::metadata(parent)?;
        // A root-owned sticky directory cannot rename another root-owned entry.
        if !meta.is_dir()
            || meta.uid() != 0
            || (meta.mode() & 0o022 != 0 && meta.mode() & libc::S_ISVTX == 0)
        {
            return Err(invalid(
                "kernel CoW runtime directory is writable by another user",
            ));
        }
    }
    let file = File::open(&path)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.uid() != 0 || meta.mode() & 0o022 != 0 {
        return Err(invalid(
            "kernel CoW runtime artifact is not root-owned and immutable",
        ));
    }
    Ok((path, file))
}

fn verified_asset(root: &Path, manifest: &serde_json::Value, artifact: &str) -> io::Result<File> {
    let mut entries = manifest["artifacts"].as_array()
        .ok_or_else(|| invalid("bundle has no artifact list"))?
        .iter().filter(|item| item["path"] == artifact);
    let entry = entries.next().ok_or_else(|| invalid("missing kernel CoW runtime asset"))?;
    if entries.next().is_some() {
        return Err(invalid("kernel CoW runtime asset occurs twice in the manifest"));
    }
    let (_, mut file) = trusted_file(root, artifact)?;
    let mut hash = Sha256::new();
    let length = io::copy(&mut file, &mut hash)?;
    if entry["size"].as_u64() != Some(length)
        || entry["sha256"].as_str() != Some(&format!("{:x}", hash.finalize()))
    {
        return Err(invalid("kernel CoW runtime asset differs from the registered bundle"));
    }
    Ok(file)
}

pub(super) fn verified_assets(bundle: &str, expected_executable: Option<&str>) -> io::Result<(String, [File; 2])> {
    let executable = std::env::current_exe()?;
    let root = executable.parent().ok_or_else(|| invalid("missing runtime bundle directory"))?;
    let (_, manifest_file) = trusted_file(root, "runtime-bundle.json")?;
    let mut raw = Vec::new();
    manifest_file.take(1024 * 1024 + 1).read_to_end(&mut raw)?;
    if raw.len() > 1024 * 1024 {
        return Err(invalid("oversized runtime bundle manifest"));
    }
    let manifest: serde_json::Value = serde_json::from_slice(&raw)?;
    let executable = manifest["artifacts"].as_array().into_iter().flatten()
        .find(|item| item["path"] == "smolvm-bin")
        .and_then(|item| item["sha256"].as_str())
        .ok_or_else(|| invalid("runtime executable is absent from the bundle"))?;
    let executable_digest = format!("sha256:{executable}");
    if expected_executable.is_some_and(|expected| expected != executable_digest) {
        return Err(invalid("kernel CoW source executable measurement differs"));
    }
    let validated = smolvm_runtime_protocol::handshake(manifest.clone(), executable).map_err(invalid)?;
    if validated.bundle_digest != bundle || manifest["bundle_digest"] != bundle {
        return Err(invalid("kernel CoW anchor runtime bundle changed"));
    }
    Ok((executable_digest, [
        verified_asset(root, &manifest, "lib/libkrunfw.so.5")?,
        verified_asset(root, &manifest, "lib/libkrun.so.2")?,
    ]))
}

fn load_asset(file: &File, flags: libc::c_int) -> io::Result<*mut libc::c_void> {
    let meta = file.metadata()?;
    let fd_flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFL) };
    if !meta.is_file() || meta.uid() != 0 || meta.mode() & 0o022 != 0 || fd_flags < 0
        || fd_flags & (libc::O_ACCMODE | libc::O_PATH) != libc::O_RDONLY
    {
        return Err(invalid("invalid pinned kernel CoW library"));
    }
    let path = CString::new(format!("/proc/self/fd/{}", file.as_raw_fd()))?;
    let handle = unsafe { libc::dlopen(path.as_ptr(), flags) };
    if handle.is_null() {
        return Err(invalid("could not load the pinned kernel CoW library"));
    }
    Ok(handle)
}

pub(super) fn with_verified_vmm<T>(
    assets: &[File; 2],
    probe: impl FnOnce(&libloading::os::unix::Library) -> Option<T>,
) -> Option<T> {
    use libloading::os::unix::Library;
    unsafe {
        let _firmware = Library::from_raw(load_asset(&assets[0], libc::RTLD_GLOBAL | libc::RTLD_LAZY).ok()?);
        let vmm = Library::from_raw(load_asset(&assets[1], libc::RTLD_LAZY).ok()?);
        probe(&vmm)
    }
}

fn libraries(assets: &[File; 2], hugepage_2mb: bool) -> io::Result<(Import, Export, Option<ExportRange>)> {
    load_asset(&assets[0], libc::RTLD_LAZY | libc::RTLD_GLOBAL)?;
    let handle = load_asset(&assets[1], libc::RTLD_LAZY)?;
    // SAFETY: the bundle supplies the named, versioned C ABI.
    let symbol = if hugepage_2mb {
        c"krun_import_worker_kernel_cow_anchor_pmd_v1"
    } else {
        c"krun_import_worker_kernel_cow_anchor_v1"
    };
    let import = unsafe { libc::dlsym(handle, symbol.as_ptr()) };
    let export = unsafe { libc::dlsym(handle, c"krun_write_worker_kernel_cow_anchor_v1".as_ptr()) };
    let range = unsafe { libc::dlsym(handle, c"krun_write_worker_kernel_cow_anchor_range_v1".as_ptr()) };
    if import.is_null() || export.is_null() {
        return Err(invalid("runtime bundle lacks the kernel CoW anchor ABI"));
    }
    // SAFETY: the verified symbols implement the exact private signatures.
    Ok(unsafe {
        (
            std::mem::transmute::<_, Import>(import),
            std::mem::transmute::<_, Export>(export),
            std::mem::transmute::<_, Option<ExportRange>>(range),
        )
    })
}

fn lockdown() -> io::Result<()> {
    const LD_ABS: u16 = 0x20;
    const EQ: u16 = 0x15;
    const RET: u16 = 0x06;
    const X86_64: u32 = 0xc000_003e;
    let instruction = |code, k, jt, jf| libc::sock_filter { code, jt, jf, k };
    let mut filter = vec![
        instruction(LD_ABS, 4, 0, 0), // seccomp_data.arch
        instruction(EQ, X86_64, 1, 0),
        instruction(RET, libc::SECCOMP_RET_KILL_PROCESS, 0, 0),
        instruction(LD_ABS, 0, 0, 0), // seccomp_data.nr
    ];
    for allowed in [
        libc::SYS_accept4,
        libc::SYS_close,
        libc::SYS_getsockopt,
        libc::SYS_setsockopt,
        libc::SYS_read,
        libc::SYS_write,
        libc::SYS_recvfrom,
        libc::SYS_sendto,
        libc::SYS_clock_gettime,
        libc::SYS_restart_syscall,
        libc::SYS_rt_sigreturn,
        libc::SYS_exit,
        libc::SYS_exit_group,
    ] {
        filter.push(instruction(EQ, allowed as u32, 0, 1));
        filter.push(instruction(RET, libc::SECCOMP_RET_ALLOW, 0, 0));
    }
    // No mapping, cloning, opening files, CoW imports, or other peer creation.
    filter.push(instruction(RET, libc::SECCOMP_RET_KILL_PROCESS, 0, 0));
    let program = libc::sock_fprog {
        len: filter.len() as u16,
        filter: filter.as_mut_ptr(),
    };
    // SAFETY: single-threaded and supplied the initialized cBPF vector.
    if unsafe {
        libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0
            || libc::prctl(libc::PR_SET_SECCOMP, libc::SECCOMP_MODE_FILTER, &program) != 0
    } {
        return Err(io::Error::last_os_error());
    }
    // libc may use munmap when destroying heap allocations. The process
    // holds this small buffer until exit together with the verified library.
    std::mem::forget(filter);
    Ok(())
}

fn serve(socket: &mut Socket, export: Export, range: Option<ExportRange>) -> io::Result<()> {
    if ipc::peer(socket)?.uid != 0 {
        return Err(io::Error::from(io::ErrorKind::PermissionDenied));
    }
    socket.set_read_timeout(Some(Duration::from_secs(2)))?;
    socket.set_write_timeout(Some(Duration::from_secs(90)))?;
    let mut op = [0];
    socket.read_exact(&mut op)?;
    match op[0] {
        b'Q' => socket.write_all(b"+"),
        b'R' => {
            socket.write_all(b"+")?;
            // SAFETY: the root peer requested a stream and the fd stays open.
            let status = unsafe { export(socket.as_raw_fd()) };
            if status == 0 {
                socket.write_all(b"+")?;
            }
            Ok(())
        }
        b'D' => {
            let write_range = range.ok_or(io::ErrorKind::Unsupported)?;
            socket.set_read_timeout(Some(Duration::from_secs(90)))?;
            socket.write_all(b"+")?;
            loop {
                let mut request = [0; 16];
                socket.read_exact(&mut request)?;
                let offset = u64::from_be_bytes(request[..8].try_into().unwrap());
                let length = u64::from_be_bytes(request[8..].try_into().unwrap());
                // SAFETY: the fd stays open and the anchor bounds the packed range.
                let status = unsafe { write_range(socket.as_raw_fd(), offset, length) };
                if status != 0 {
                    return Err(io::Error::from_raw_os_error(-status));
                }
                socket.write_all(b"+")?;
            }
        }
        _ => Err(invalid("unknown kernel CoW anchor request")),
    }
}

fn handle_connection(mut socket: Socket, export: Export, range: Option<ExportRange>) {
    let _ = serve(&mut socket, export, range);
    // OwnedFd's debug drop checks F_GETFD. The locked-down helper only
    // needs close(2) here, including when a client disconnects early.
    let fd = socket.into_raw_fd();
    // SAFETY: ownership was transferred above and Linux releases the fd on EINTR.
    unsafe { libc::close(fd) };
}

fn receive_packet(boot: &Socket) -> io::Result<ipc::Packet> {
    ipc::receive_packet(boot).map_err(|fault| io::Error::other(fault.message))
}

enum Bootstrap {
    Empty,
    Pinned([File; 2]),
    Bound(Vec<Region>, OwnedFd),
}

fn receive_bootstrap(boot: &Socket) -> io::Result<(Init, Bootstrap)> {
    let packet = receive_packet(boot)?;
    let mut init: Init = serde_json::from_slice(&packet.body)?;
    let bootstrap = if let Some(regions) = init.regions.take() {
        if init.assets_pinned {
            return Err(invalid("legacy donor handoff cannot carry runtime assets"));
        }
        Bootstrap::Bound(regions, donor_fd(packet.descriptors)?)
    } else if init.assets_pinned {
        let [firmware, library] = <[OwnedFd; 2]>::try_from(packet.descriptors)
            .map_err(|_| invalid("anchor requires two pinned library descriptors"))?;
        Bootstrap::Pinned([firmware.into(), library.into()])
    } else {
        if !packet.descriptors.is_empty() {
            return Err(invalid("empty kernel CoW helper cannot receive a donor"));
        }
        Bootstrap::Empty
    };
    Ok((init, bootstrap))
}

fn receive_binding(boot: &Socket) -> io::Result<(Vec<Region>, OwnedFd)> {
    let packet = receive_packet(boot)?;
    Ok((serde_json::from_slice(&packet.body)?, donor_fd(packet.descriptors)?))
}

fn donor_fd(packet: Vec<OwnedFd>) -> io::Result<OwnedFd> {
    let [donor]: [OwnedFd; 1] = packet
        .try_into()
        .map_err(|_| invalid("kernel CoW anchor needs exactly one donor pidfd"))?;
    Ok(donor)
}

pub(super) fn run() -> io::Result<()> {
    // SAFETY: inherited standard input is the launch socket. Close any fds
    // other than this connection and standard output/error before loading.
    if unsafe { libc::geteuid() } != 0 {
        return Err(io::Error::from(io::ErrorKind::PermissionDenied));
    }
    if unsafe { libc::syscall(libc::SYS_close_range, 3_u32, u32::MAX, 0_u32) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let boot = Socket::from(unsafe { OwnedFd::from_raw_fd(0) });
    if ipc::peer(&boot)?.uid != 0 {
        return Err(io::Error::from(io::ErrorKind::PermissionDenied));
    }
    boot.set_read_timeout(Some(Duration::from_secs(15)))?;
    let (init, bootstrap) = receive_bootstrap(&boot)?;
    if !in_scope(std::process::id() as i32, &init.helper_id)? {
        return Err(invalid("kernel CoW anchor is outside its Worker scope"));
    }
    let (dir, address) = command_address(&init.directory, &init.helper_id)?;
    let listener = Socket::new(Domain::UNIX, Type::STREAM, None)?;
    let (import, export, range) = match &bootstrap {
        Bootstrap::Pinned(assets) => libraries(assets, init.hugepage_2mb)?,
        _ => libraries(&verified_assets(&init.bundle_digest, Some(&init.executable_digest))?.1, init.hugepage_2mb)?,
    };
    let (regions, donor, prepared) = match bootstrap {
        Bootstrap::Bound(regions, donor) => (regions, donor, false),
        Bootstrap::Empty | Bootstrap::Pinned(_) => {
            // The helper has no donor and cannot import any RAM yet.
            boot.set_read_timeout(Some(Duration::from_secs(120)))?;
            ipc::send(&boot, b"P")?;
            let (regions, donor) = receive_binding(&boot)?;
            (regions, donor, true)
        }
    };
    let bytes = packed_size(&regions).map_err(invalid)?;
    listener.bind(&address)?;
    drop(dir);
    // SAFETY: this is the dedicated final helper process, with an authenticated
    // held donor, valid C layouts and no other threads.
    let started = Instant::now();
    let status = unsafe {
        import(
            donor.into_raw_fd(),
            regions.as_ptr(),
            regions.len(),
            ANCHOR_UID,
            ANCHOR_UID,
        )
    };
    eprintln!(
        "smolvm kernel CoW anchor capture={} import_bootstrap_us={} ram_bytes={} status={}",
        init.capture_id,
        started.elapsed().as_micros(),
        bytes,
        status,
    );
    if status != 0 {
        return Err(io::Error::from_raw_os_error(-status));
    }
    // SAFETY: these simple process attributes apply to the only thread.
    if unsafe {
        libc::geteuid() != ANCHOR_UID
            || libc::getegid() != ANCHOR_UID
            || libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) != 0
    } {
        return Err(invalid("kernel CoW anchor credential lockdown failed"));
    }
    // Listen after the drop so SO_PEERCRED attests to the restricted identity.
    listener.listen(4)?;
    drop(init);
    drop(regions);
    let boot_fd = boot.into_raw_fd();
    // SAFETY: the listener has a different fd, and there is no required output
    // after readiness. Ignore SIGPIPE from interrupted durable exports.
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
        libc::close(1);
        libc::close(2);
    }
    lockdown()?;
    // The notice is only a wakeup. The Worker authenticates the restricted
    // command socket and reads its Q receipt before publishing the anchor.
    if prepared {
        // SAFETY: the original bootstrap fd remains open and write is allowed.
        unsafe { libc::write(boot_fd, b"I".as_ptr().cast(), 1) };
    }
    // SAFETY: ownership was transferred above. Debug OwnedFd drop needs fcntl.
    unsafe { libc::close(boot_fd) };
    loop {
        match listener.accept() {
            Ok((socket, _)) => handle_connection(socket, export, range),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => (),
            Err(error) => return Err(error),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::process::ExitStatusExt;
    use std::process::Command;

    const SANDBOX_TEST: &str = "SMOLVM_TEST_ONLY_ANCHOR_SECCOMP";

    #[test]
    fn serves_repeated_connections_after_lockdown() {
        const CHILD: &str = "SMOLVM_TEST_ONLY_ANCHOR_CONNECTIONS";
        if std::env::var_os(CHILD).is_none() {
            let status = Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "kernel_mm_anchor_process::tests::serves_repeated_connections_after_lockdown",
                ])
                .env(CHILD, "1")
                .status()
                .unwrap();
            assert!(status.success(), "locked-down connection handler: {status}");
            return;
        }
        unsafe extern "C" fn unused_export(_: libc::c_int) -> i32 {
            -libc::EINVAL
        }
        unsafe extern "C" fn range(fd: libc::c_int, offset: u64, length: u64) -> i32 {
            let bytes = match (offset, length) {
                (4096, 2) => &b"ab"[..],
                (16384, 1) => &b"c"[..],
                _ => return -libc::EINVAL,
            };
            if unsafe { libc::write(fd, bytes.as_ptr().cast(), bytes.len()) } == bytes.len() as isize {
                0
            } else {
                -libc::EIO
            }
        }
        let (mut first, server1) = Socket::pair(Domain::UNIX, Type::STREAM, None).unwrap();
        let (mut second, server2) = Socket::pair(Domain::UNIX, Type::STREAM, None).unwrap();
        first.write_all(b"D").unwrap();
        for field in [4096_u64, 2, 16384, 1] {
            first.write_all(&field.to_be_bytes()).unwrap();
        }
        first.shutdown(std::net::Shutdown::Write).unwrap();
        second.write_all(b"Q").unwrap();
        // Only the Worker UID receives a reply. Unprivileged test runs also
        // exercise two rejected connections closing under the same filter.
        let root_peer = unsafe { libc::geteuid() } == 0;
        lockdown().unwrap();
        handle_connection(server1, unused_export, Some(range));
        handle_connection(server2, unused_export, None);
        let mut data = [0; 6];
        let mut reply = [0];
        let ok = !root_peer
            || (first.read_exact(&mut data).is_ok()
                && data == *b"+ab+c+"
                && second.read_exact(&mut reply).is_ok()
                && reply == *b"+");
        // Skip test framework output and allocator teardown under the filter.
        unsafe { libc::_exit(if ok { 0 } else { 1 }) }
    }

    #[test]
    fn bootstrap_cannot_receive_a_donor_until_the_binding_message() {
        let (sender, receiver) = Socket::pair(Domain::UNIX, Type::SEQPACKET, None).unwrap();
        let init = Init {
            directory: PathBuf::from("/run/anchor"),
            capture_id: "capture-test".into(),
            helper_id: "helper-test".into(),
            bundle_digest: "bundle-test".into(),
            executable_digest: "executable-test".into(),
            assets_pinned: false,
            hugepage_2mb: false,
            regions: None,
        };
        let body = serde_json::to_vec(&init).unwrap();
        let fd = OwnedFd::from(File::open("/dev/null").unwrap());
        ipc::send_packet(&sender, &body, std::slice::from_ref(&fd)).unwrap();
        assert!(receive_bootstrap(&receiver).is_err());
        ipc::send(&sender, &body).unwrap();
        let (decoded, state) = receive_bootstrap(&receiver).unwrap();
        assert_eq!(decoded.capture_id, init.capture_id);
        assert!(matches!(state, Bootstrap::Empty));

        ipc::send_packet(&sender, b"[]", std::slice::from_ref(&fd)).unwrap();
        assert!(receive_binding(&receiver).unwrap().0.is_empty());
        for fds in [vec![], vec![fd.try_clone().unwrap(), fd]] {
            ipc::send_packet(&sender, b"[]", &fds).unwrap();
            assert!(receive_binding(&receiver).is_err());
        }
    }

    #[test]
    fn restricts_mprotect_after_import_even_with_maywrite() {
        let output = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "kernel_mm_anchor_process::tests::sandbox_child",
                "--nocapture",
            ])
            .env(SANDBOX_TEST, "1")
            .output()
            .unwrap();
        assert_eq!(output.status.signal(), Some(libc::SIGSYS));
        assert!(output.stdout.windows(7).any(|bytes| bytes == b"locked\n"));
    }

    #[test]
    fn sandbox_child() {
        if std::env::var_os(SANDBOX_TEST).is_none() {
            return;
        }
        let byte = 4096;
        // SAFETY: use a dedicated read-only test mapping. Leave no core file.
        let page = unsafe {
            assert_eq!(libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0), 0);
            libc::mmap(
                std::ptr::null_mut(),
                byte,
                libc::PROT_READ,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        assert_ne!(page, libc::MAP_FAILED);
        lockdown().unwrap();
        let marker = b"locked\n";
        // SAFETY: stdout is the test pipe and the mapping is valid. The
        // protection change is explicitly disallowed by the helper sandbox.
        unsafe {
            libc::write(1, marker.as_ptr().cast(), marker.len());
            libc::syscall(
                libc::SYS_mprotect,
                page,
                byte,
                libc::PROT_READ | libc::PROT_WRITE,
            );
            libc::_exit(66);
        }
    }
}

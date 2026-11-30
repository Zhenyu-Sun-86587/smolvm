//! Discover the installed Worker ABI before admitting an anonymous RAM launch.
use crate::ipc::{Fault, Result};
use smolvm_runtime_protocol::kernel_cow::boot_capability;

pub(crate) struct Import {
    pub capture_id: String,
    pub proof_digest: String,
}

pub(crate) const UNAVAILABLE: &str = "worker_kernel_cow_unavailable";
// libkrun's QUERY succeeds only after discovering this UAPI layout.
pub(crate) const ABI_DIGEST: &str =
    "sha256:03e38c51fd9ac381993e22a9e9116060a0d867f39da57de3b717a2c6fa3a37a2";

pub(crate) fn require_worker(bundle: &str) -> Result<()> {
    if worker_available(bundle) {
        Ok(())
    } else {
        Err(Fault::new(
            "E_CAPABILITY_UNSUPPORTED",
            "installed Worker bundle and kernel do not support this Kernel CoW RAM profile",
        ))
    }
}

pub(crate) fn capability(bundle: &str) -> serde_json::Value {
    serde_json::json!(boot_capability(Some(worker_available(bundle))))
}

#[cfg(not(target_arch = "x86_64"))]
pub(crate) fn worker_available(_: &str) -> bool {
    false
}

#[cfg(not(target_arch = "x86_64"))]
pub(crate) fn duplicate_anchor_assets(bundle: &str, _: &str) -> Result<Vec<std::os::fd::OwnedFd>> {
    require_worker(bundle)?;
    unreachable!("kernel CoW anchor admission is x86-64 only")
}

#[cfg(target_arch = "x86_64")]
fn runtime_symbols_available(
    vmm: impl FnMut(&[u8]) -> bool,
    anchor: impl FnMut(&[u8]) -> bool,
) -> bool {
    [
        b"krun_enable_worker_kernel_cow_v1\0".as_slice(),
        b"krun_import_worker_kernel_cow_v1\0".as_slice(),
    ]
    .into_iter()
    .all(vmm)
        && [
            b"krun_import_worker_kernel_cow_anchor_v1\0".as_slice(),
            b"krun_write_worker_kernel_cow_anchor_v1\0".as_slice(),
        ]
        .into_iter()
        .all(anchor)
}

#[cfg(target_arch = "x86_64")]
struct Installation {
    bundle: String,
    executable: String,
    assets: [std::fs::File; 2],
}

#[cfg(target_arch = "x86_64")]
static INSTALLATION: std::sync::Mutex<Option<Installation>> = std::sync::Mutex::new(None);

#[cfg(target_arch = "x86_64")]
pub(crate) fn worker_available(bundle: &str) -> bool {
    use std::os::fd::AsRawFd;
    use std::path::Path;
    if !Path::new("/sys/kernel/smolvm_cow/abi").exists() {
        return false;
    }
    let mut cache = INSTALLATION.lock().unwrap();
    if let Some(installation) = cache.as_ref() {
        return installation.bundle == bundle;
    }
    let Ok((executable, assets)) = crate::kernel_mm_anchor_process::verified_assets(bundle, None) else {
        return false;
    };
    let fd_path = |fd| format!("/proc/self/fd/{fd}");
    // Both libraries were measured and their read-only file descriptions stay
    // open for the lifetime of this installed Worker.
    let supported = unsafe {
        use libloading::os::unix::{Library, RTLD_GLOBAL, RTLD_LAZY};
        (|| -> Option<bool> {
            let _firmware = Library::open(Some(fd_path(assets[0].as_raw_fd())), RTLD_GLOBAL | RTLD_LAZY).ok()?;
            let library = Library::open(Some(fd_path(assets[1].as_raw_fd())), RTLD_LAZY).ok()?;
            let has = |symbol: &[u8]| library.get::<*const libc::c_void>(symbol).is_ok();
            let probe = library.get::<unsafe extern "C" fn() -> i32>(b"krun_probe_worker_kernel_cow_v1\0").ok()?;
            Some(runtime_symbols_available(has, has) && probe() == 0)
        })()
    } == Some(true);
    if supported {
        *cache = Some(Installation { bundle: bundle.to_owned(), executable, assets });
    }
    supported
}

#[cfg(target_arch = "x86_64")]
pub(crate) fn duplicate_anchor_assets(bundle: &str, executable: &str) -> Result<Vec<std::os::fd::OwnedFd>> {
    require_worker(bundle)?;
    let cache = INSTALLATION.lock().unwrap();
    let installation = cache.as_ref().expect("supported installation has pinned assets");
    if installation.executable != executable {
        return Err(Fault::new("E_KERNEL_ANCHOR_UNAVAILABLE", "source executable differs from pinned installation"));
    }
    installation.assets.iter().map(|asset| {
        asset.try_clone().map(Into::into).map_err(|e| Fault::new("E_HOST_IO", e.to_string()))
    }).collect()
}

#[cfg(all(test, target_arch = "x86_64"))]
mod tests {
    use super::runtime_symbols_available;

    #[test]
    fn worker_availability_requires_the_cold_target_and_anchor_entry_points() {
        fn available(_: &[u8]) -> bool {
            true
        }
        assert!(runtime_symbols_available(available, available));
        assert!(!runtime_symbols_available(
            |symbol| symbol != b"krun_import_worker_kernel_cow_v1\0",
            available,
        ));
        assert!(!runtime_symbols_available(
            available,
            |symbol| symbol != b"krun_import_worker_kernel_cow_anchor_v1\0",
        ));
        assert!(!runtime_symbols_available(
            available,
            |symbol| symbol != b"krun_write_worker_kernel_cow_anchor_v1\0",
        ));
    }
}

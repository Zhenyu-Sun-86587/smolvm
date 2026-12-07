//! Configure the deep block ABI with the original Worker file descriptions.
use super::KrunFunctions;
use smolvm_resourced::managed::Plan;
use smolvm_resourced::network_client::AttachmentDescriptor;
use std::ffi::{c_char, CString};
use std::os::fd::{AsRawFd, IntoRawFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};
use std::ptr;

#[repr(C)]
struct Layer {
    resource_id: *const c_char,
    fd: i32,
    format: u32,
}
#[repr(C)]
struct Block {
    size: u32,
    version: u32,
    attachment_id: *const c_char,
    device_id: *const c_char,
    role: *const c_char,
    volume_id: *const c_char,
    generation_id: *const c_char,
    writable_head_id: *const c_char,
    grant_id: *const c_char,
    execution_epoch: u64,
    capacity_bytes: u64,
    layers: *const Layer,
    layer_count: usize,
}
#[repr(C)]
struct HotplugBlockSlot {
    size: u32,
    version: u32,
    device_id: *const c_char,
    read_only: bool,
    position: usize,
}
type BucketRange = unsafe extern "C" fn(u32, *const c_char, i32, u64) -> i32;
type SetStorageFloor = unsafe extern "C" fn(u32, u64, u64) -> i32;
type Attach = unsafe extern "C" fn(u32, *const Block, usize) -> i32;
type AddHotplugSlots = unsafe extern "C" fn(u32, *const HotplugBlockSlot, usize) -> i32;
type Mount = unsafe extern "C" fn(u32, *const c_char, *const c_char, *const c_char) -> i32;
type Text = unsafe extern "C" fn(u32, *const c_char) -> i32;
type Toggle = unsafe extern "C" fn(u32, bool) -> i32;
type Config = unsafe extern "C" fn(u32, *const u8, usize) -> i32;

impl KrunFunctions {
    unsafe fn managed_symbol<T>(&self, name: &[u8]) -> Result<libloading::Symbol<'_, T>, String> {
        unsafe { self._handle.get(name) }.map_err(|e| e.to_string())
    }

    pub(crate) fn supports_managed_storage_floor(&self) -> bool {
        unsafe { self._handle.get::<SetStorageFloor>(b"krun_set_managed_storage_floor_v1\0").is_ok() }
    }

    /// Configure a measured, block-root guest in one process and execution scope.
    pub(crate) fn managed_boot(
        &self,
        ctx: u32,
        plan: &Plan,
        disks: &smolvm_resourced::native_client::ManagedLaunchDisks,
        helper: &[u8; 32],
        control: &Path,
        worker: &Path,
        bundle: &str,
        console_terminal: RawFd,
        network: Option<&AttachmentDescriptor>,
    ) -> Result<(), String> {
        let mut strings = Vec::new();
        let mut string = |value: &str| -> Result<*const c_char, String> {
            let owned = CString::new(value).map_err(|e| e.to_string())?;
            let pointer = owned.as_ptr();
            strings.push(owned);
            Ok(pointer)
        };
        let mut chains = Vec::new();
        let mut blocks = Vec::new();
        for set in &disks.sets {
            let mut layers = Vec::new();
            for object in &set.layers {
                let fd = disks.files
                    .get(&object.spec.resource_id)
                    .ok_or("missing Worker disk FD")?;
                let format = match object.format.as_str() {
                    "raw" => 0,
                    "qcow2" => 1,
                    _ => return Err("unsupported Worker disk format".into()),
                };
                layers.push(Layer {
                    resource_id: string(&object.spec.resource_id)?,
                    fd: fd.as_raw_fd(),
                    format,
                });
            }
            let dev = &set.device;
            let (head, grant) = match &dev.head_id {
                Some(id) => (string(id)?, string(&plan.grant_id)?),
                None => (ptr::null(), ptr::null()),
            };
            blocks.push(Block {
                size: std::mem::size_of::<Block>() as u32,
                version: 1,
                attachment_id: string(&dev.disk.attachment_id)?,
                device_id: string(&dev.disk.device_id)?,
                role: string(&dev.disk.role)?,
                volume_id: string(&dev.volume_id)?,
                generation_id: string(&dev.disk.generation_id)?,
                writable_head_id: head,
                grant_id: grant,
                execution_epoch: plan.launch.execution.execution_epoch as u64,
                capacity_bytes: dev.capacity_bytes,
                layers: layers.as_ptr(),
                layer_count: layers.len(),
            });
            chains.push(layers);
        }
        let cpath = CString::new(control.as_os_str().as_bytes()).map_err(|e| e.to_string())?;
        let mut args = plan
            .machine
            .args
            .iter()
            .map(|arg| string(arg))
            .collect::<Result<Vec<_>, _>>()?;
        args.push(ptr::null());
        let mut env = vec![
            c"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".as_ptr(),
            c"HOME=/root".as_ptr(),
        ];
        if let Some(hostname) = plan.machine.hostname.as_deref().filter(|name| !name.is_empty()) {
            env.push(string(&format!("HOSTNAME={hostname}"))?);
        }
        let system = plan.machine.boot_profile == "system-debian-v1";
        if system {
            env.push(c"KRUN_INIT_PID1=1".as_ptr());
        }
        if plan.boot_environment.is_some() {
            env.push(c"SMOLVM_BOOT_ENVIRONMENT=1".as_ptr());
        }
        if let Some(attached) = network {
            env.push(string(&format!(
                "KRUN_STATIC_IPV4={}/{},{},{}",
                attached.guest_ipv4,
                attached.guest_prefix,
                attached.gateway_ipv4,
                attached.gateway_ipv4
            ))?);
        }
        env.push(ptr::null());
        let execution = &plan.launch.execution;
        let guest_relay = std::env::var_os("SMOLVM_GUEST_RELAY_DIR")
            .map(|dir| {
                let dir = PathBuf::from(dir);
                if !dir.is_absolute()
                    || dir
                        .components()
                        .any(|part| !matches!(part, Component::RootDir | Component::Normal(_)))
                {
                    return Err("invalid Guest relay directory".to_owned());
                }
                let incarnation = execution
                    .incarnation_id
                    .as_deref()
                    .ok_or("missing Guest relay incarnation")?;
                let path = dir.join(format!("{incarnation}.sock"));
                let bytes = path.as_os_str().as_bytes();
                if bytes.len() >= 108 {
                    return Err("Guest relay path exceeds the Unix socket address".to_owned());
                }
                CString::new(bytes).map_err(|e| e.to_string())
            })
            .transpose()?;
        let pivot=serde_json::to_vec(&serde_json::json!({"socket":worker,"worker_uid":0,"bundle_digest":bundle,
            "instance_id":execution.instance_id,"incarnation_id":execution.incarnation_id,"execution_epoch":execution.execution_epoch})).map_err(|e|e.to_string())?;
        // The Library owns every function symbol and stays resident through start_enter.
        // Strings, layer arrays and descriptors outlive the entire attach call, which
        // duplicates the FDs. No filename is substituted for a Worker grant.
        unsafe {
            let attach = self.managed_symbol::<Attach>(b"krun_attach_block_set_v1\0")?;
            let mount = self.managed_symbol::<Mount>(b"krun_set_root_disk_remount\0")?;
            let kernel_console = self.managed_symbol::<Text>(b"krun_set_kernel_console\0")?;
            let irq = self.managed_symbol::<Toggle>(b"krun_split_irqchip\0")?;
            let configure_pivot = self.managed_symbol::<Config>(b"krun_configure_worker_block_pivot_v1\0")?;
            if plan.machine.trusted_memory_merge {
                let merge = self.managed_symbol::<Toggle>(b"krun_set_trusted_memory_merge\0")?;
                self.check_managed("trusted Native RAM", merge(ctx, true))?;
            }
            if plan.machine.live_compute_growth && plan.restore.is_none() {
                let resize = self
                    .set_live_resize
                    .ok_or("the installed VMM lacks the requested live compute geometry")?;
                self.check_managed("managed CPU and RAM hot-add", resize(ctx, 3))?;
            }
            if !disks.ranges.is_empty() {
                let range = self._handle.get::<BucketRange>(b"krun_set_managed_block_range_v1\0")
                    .map_err(|_| "installed libkrun lacks the managed Bucket range reader".to_owned())?;
                for (id, (bytes, fd)) in &disks.ranges {
                    self.check_managed("managed Bucket base", range(ctx, string(id)?, fd.as_raw_fd(), *bytes))?;
                }
            }
            if let Some(floor) = disks.storage_floor {
                let configure_floor = self._handle.get::<SetStorageFloor>(b"krun_set_managed_storage_floor_v1\0")
                    .map_err(|_| "installed libkrun lacks the managed storage floor reader".to_owned())?;
                self.check_managed("managed storage floor", configure_floor(ctx, floor.bytes, floor.percent))?;
            }
            self.check_managed("block set", attach(ctx, blocks.as_ptr(), blocks.len()))?;
            if let Ok(add_slots) = self._handle.get::<AddHotplugSlots>(b"krun_add_hotplug_block_slots_v1\0") {
                let mut hotplug_slots = Vec::new();
                if let Some(restore) = &plan.restore {
                    for slot in &restore.hotplug_slots {
                        hotplug_slots.push(HotplugBlockSlot {
                            size: std::mem::size_of::<HotplugBlockSlot>() as u32,
                            version: 1,
                            device_id: string(&slot.device_id)?,
                            read_only: slot.read_only,
                            position: slot.position,
                        });
                    }
                } else if system {
                    // Pre-allocate 4 RW + 2 RO dormant virtio-blk hotplug slots on System VMs,
                    // capped so total block devices stay safely within x86_64 IOAPIC IRQ budget.
                    const MAX_TOTAL_BLOCKS: usize = 10;
                    let existing: std::collections::HashSet<&str> = disks
                        .sets
                        .iter()
                        .map(|set| set.device.disk.device_id.as_str())
                        .collect();
                    let defaults: [(&str, bool); 6] = [
                        ("hotplug-rw-0", false),
                        ("hotplug-rw-1", false),
                        ("hotplug-rw-2", false),
                        ("hotplug-rw-3", false),
                        ("hotplug-ro-0", true),
                        ("hotplug-ro-1", true),
                    ];
                    let mut total = blocks.len();
                    for (slot_id, read_only) in defaults {
                        if existing.contains(slot_id) || total >= MAX_TOTAL_BLOCKS {
                            continue;
                        }
                        hotplug_slots.push(HotplugBlockSlot {
                            size: std::mem::size_of::<HotplugBlockSlot>() as u32,
                            version: 1,
                            device_id: string(slot_id)?,
                            read_only,
                            position: usize::MAX,
                        });
                        total += 1;
                    }
                }
                if !hotplug_slots.is_empty() {
                    self.check_managed(
                        "hotplug block slots",
                        add_slots(ctx, hotplug_slots.as_ptr(), hotplug_slots.len()),
                    )?;
                }
            }
            self.check_managed(
                "VM resources",
                (self.set_vm_config)(ctx, plan.machine.cpus, plan.machine.memory_mib),
            )?;
            if plan.restore.is_none() {
                match std::env::var("SMOLVM_MANAGED_CPU_PROFILE").as_deref() {
                    Ok("amd-zen4-migrate-v1") => self.check_managed(
                        "AMD Zen 4 migration CPU profile", (self.set_cpu_template)(ctx, 2),
                    )?,
                    Err(std::env::VarError::NotPresent) => (),
                    _ => return Err("unknown managed Guest CPU profile".into()),
                }
            }
            self.managed_console(ctx, console_terminal)?;
            self.check_managed("kernel console", kernel_console(ctx, c"hvc0".as_ptr()))?;
            let root_flags = if plan.machine.disks[0].read_only {
                c"ro,noload"
            } else {
                c"rw"
            };
            self.check_managed(
                "root disk",
                mount(
                    ctx,
                    c"/dev/vda".as_ptr(),
                    c"ext4".as_ptr(),
                    root_flags.as_ptr(),
                ),
            )?;
            if system || guest_relay.is_some() {
                self.check_managed("managed vsock", (self.add_vsock)(ctx, 0))?;
            }
            if system {
                let path = control.with_file_name("agent.sock");
                let guest_socket =
                    CString::new(path.as_os_str().as_bytes()).map_err(|e| e.to_string())?;
                self.check_managed(
                    "System Guest Agent",
                    (self.add_vsock_port2)(ctx, smolvm_protocol::ports::AGENT_CONTROL, guest_socket.as_ptr(), true),
                )?;
                // Preserve the port/direction geometry when rebinding a parked System Guest.
                let bell = control.with_file_name(crate::runtime_ext::managed::READY_BELL);
                let bell = CString::new(bell.as_os_str().as_bytes()).map_err(|e| e.to_string())?;
                self.check_managed("System Guest ready", (self.add_vsock_port2)(
                    ctx, smolvm_protocol::ports::AGENT_READY, bell.as_ptr(), false,
                ))?;
            }
            if let Some(path) = guest_relay.as_ref() {
                self.check_managed(
                    "Guest management relay",
                    (self.add_vsock_port2)(ctx, 6001, path.as_ptr(), false),
                )?;
            }
            self.check_managed("workdir", (self.set_workdir)(ctx, c"/".as_ptr()))?;
            self.check_managed(
                "Guest executable",
                (self.set_exec)(
                    ctx,
                    string(&plan.machine.init)?,
                    args.as_ptr(),
                    env.as_ptr(),
                ),
            )?;
            self.check_managed(
                "identity helper",
                self.set_guest_identity_helper
                    .ok_or("missing Guest identity ABI")?(
                    ctx, helper.as_ptr(), helper.len()
                ),
            )?;
            self.check_managed(
                "native control",
                self.set_control_socket
                    .ok_or("missing native control ABI")?(ctx, cpath.as_ptr()),
            )?;
            self.check_managed("interrupt controller", irq(ctx, false))?;
            self.check_managed(
                "Worker block pivot",
                configure_pivot(ctx, pivot.as_ptr(), pivot.len()),
            )?;
        }
        Ok(())
    }
}

impl KrunFunctions {
    fn managed_console(&self, ctx: u32, terminal: RawFd) -> Result<(), String> {
        type Add = unsafe extern "C" fn(u32) -> i32;
        type Tty = unsafe extern "C" fn(u32, u32, *const c_char, RawFd) -> i32;
        type Pipe = unsafe extern "C" fn(u32, u32, *const c_char, RawFd, RawFd) -> i32;
        unsafe {
            let add = self.managed_symbol::<Add>(b"krun_add_virtio_console_multiport\0")?;
            let tty = self.managed_symbol::<Tty>(b"krun_add_console_port_tty\0")?;
            let pipe = self.managed_symbol::<Pipe>(b"krun_add_console_port_inout\0")?;
            let console = add(ctx);
            let console = u32::try_from(console).map_err(|_| format!("add virtio console returned {console}"))?;
            // Keep the default managed port order and names for restored guests.
            self.check_managed("Guest terminal", tty(ctx, console, c"".as_ptr(), terminal))?;
            for (name, input, output) in [
                (c"krun-stdin", 0, -1),
                (c"krun-stdout", -1, 1),
                (c"krun-stderr", -1, 2),
            ] {
                self.check_managed("console pipe", pipe(ctx, console, name.as_ptr(), input, output))?;
            }
        }
        Ok(())
    }

    pub(crate) fn enable_managed_hugepage_2mb(&self, ctx: u32) -> Result<(), String> {
        unsafe {
            let enable = self.managed_symbol::<Toggle>(b"krun_set_hugepage_2mb\0")?;
            self.check_managed("2 MiB guest RAM", enable(ctx, true))
        }
    }

    pub(crate) fn enable_managed_kernel_cow(&self, ctx: u32) -> Result<(), String> {
        unsafe {
            let enable = self._handle.get::<unsafe extern "C" fn(u32) -> i32>(
                b"krun_enable_worker_kernel_cow_v1\0",
            ).map_err(|error| error.to_string())?;
            self.check_managed("Kernel CoW RAM profile", enable(ctx))
        }
    }

    pub(crate) fn import_managed_kernel_cow(
        &self,
        ctx: u32,
        memory: smolvm_resourced::native_client::KernelForkMemory,
        uid: u32,
        gid: u32,
    ) -> Result<(), String> {
        use smolvm_runtime_protocol::kernel_cow::Region;
        type Import = unsafe extern "C" fn(
            u32, i32, *const Region, usize, *const u8, usize, u32, u32, u32,
        ) -> i32;
        let kvm_group = crate::process::kvm_group_gid().unwrap_or(0);
        unsafe {
            let import = self.managed_symbol::<Import>(b"krun_import_worker_kernel_cow_v1\0")?;
            // The donor pidfd is transferred at entry, including when the
            // runtime rejects the import. This process never needs it again.
            let status = import(
                ctx,
                memory.donor.into_raw_fd(),
                memory.regions.as_ptr(),
                memory.regions.len(),
                memory.checkpoint.as_ptr(),
                memory.checkpoint.len(),
                uid,
                gid,
                kvm_group,
            );
            self.check_managed("Kernel CoW RAM import", status)?;
            if libc::geteuid() != uid || libc::getegid() != gid {
                return Err("Kernel CoW bootstrap did not assume its execution credentials".into());
            }
        }
        Ok(())
    }

    pub(crate) fn managed_restore(
        &self,
        ctx: u32,
        plan: &Plan,
        restore: &smolvm_resourced::managed::Restore,
        memory: &smolvm_resourced::native_client::ForkMemory,
        directory: &Path,
    ) -> Result<(), String> {
        use std::io::Write;
        use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
        type Ram = unsafe extern "C" fn(u32, *const u8, usize, *const i32, usize) -> i32;
        let snapshot = directory.join("capture");
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&snapshot)
            .map_err(|e| e.to_string())?;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o400)
            .custom_flags(libc::O_NOFOLLOW)
            .open(snapshot.join("checkpoint.bin"))
            .map_err(|e| e.to_string())?;
        file.write_all(&memory.checkpoint)
            .map_err(|e| e.to_string())?;
        drop(file);
        let path = CString::new(snapshot.as_os_str().as_bytes()).map_err(|e| e.to_string())?;
        let fds: Vec<_> = memory.ram.iter().map(AsRawFd::as_raw_fd).collect();
        unsafe {
            let import = self.managed_symbol::<Ram>(b"krun_set_diskless_snapshot_ram_v1\0")?;
            self.check_managed(
                "parked checkpoint",
                self.set_snapshot.ok_or("missing snapshot loader")?(ctx, path.as_ptr()),
            )?;
            self.check_managed(
                "sealed RAM closure",
                import(
                    ctx,
                    memory.descriptor.as_ptr(),
                    memory.descriptor.len(),
                    fds.as_ptr(),
                    fds.len(),
                ),
            )?;
        }
        self.managed_target_authority(ctx, plan, restore, &memory.authority)
    }

    pub(crate) fn prepare_incoming_migration(
        &self, ctx: u32, cpus: u8, ram: i32, layout: &[u8],
    ) -> Result<(), String> {
        type Prepare = unsafe extern "C" fn(u32, u8, i32, *const u8, usize) -> i32;
        unsafe {
            let prepare = self.managed_symbol::<Prepare>(b"krun_prepare_worker_migration_v1\0")?;
            self.check_managed("incoming KVM", prepare(ctx, cpus, ram, layout.as_ptr(), layout.len()))
        }
    }

    pub(crate) fn managed_statepoint(
        &self,
        ctx: u32,
        plan: &Plan,
        restore: &smolvm_resourced::managed::Restore,
        durable: &smolvm_resourced::managed_state_restore::Durable,
    ) -> Result<(), String> {
        let config = serde_json::to_vec(&serde_json::json!({
            "operation_id":plan.launch.operation_id,"request_digest":plan.launch.request_digest,
            "capture_id":restore.capture_id,"lease_id":durable.lease_id,"volume_restore_policy":durable.mode
        })).map_err(|e| e.to_string())?;
        unsafe {
            let attach = self.managed_symbol::<Config>(b"krun_configure_worker_statepoint_restore_v1\0")?;
            self.check_managed(
                "durable StatePoint",
                attach(ctx, config.as_ptr(), config.len()),
            )
        }
    }

    pub(crate) fn managed_target_authority(
        &self,
        ctx: u32,
        plan: &Plan,
        restore: &smolvm_resourced::managed::Restore,
        authority: &smolvm_resourced::native_client::TargetAuthority,
    ) -> Result<(), String> {
        type Authority = unsafe extern "C" fn(u32, i32, *const u8, *const u8, u64) -> i32;
        unsafe {
            let configure = self.managed_symbol::<Authority>(b"krun_set_guest_target_authority_v1\0")?;
            self.check_managed(
                "target identity authority",
                configure(
                    ctx,
                    authority.authority.as_raw_fd(),
                    authority.anchor.as_ptr(),
                    authority.context.as_ptr(),
                    plan.launch.execution.execution_epoch as u64,
                ),
            )?;
            type TargetEvent = unsafe extern "C" fn(u32, i32) -> i32;
            let register = self.managed_symbol::<TargetEvent>(b"krun_set_guest_target_event_v1\0")?;
            self.check_managed("target identity event", register(ctx, authority.event.as_raw_fd()))?;
            if restore.source_pivot {
                let configure = self.managed_symbol::<Config>(b"krun_configure_worker_block_restore_v1\0")?;
                let proof=serde_json::to_vec(&serde_json::json!({"operation_id":plan.launch.operation_id,"request_digest":plan.launch.request_digest,
                    "source_pivot_id":restore.batch_id,"grant_id":plan.grant_id,"expected_revision":2})).map_err(|e| e.to_string())?;
                self.check_managed(
                    "restored writer set",
                    configure(ctx, proof.as_ptr(), proof.len()),
                )?;
            }
        }
        Ok(())
    }

    fn check_managed(&self, step: &str, status: i32) -> Result<(), String> {
        if status == 0 {
            Ok(())
        } else {
            let detail = self.last_error_message().unwrap_or_default();
            Err(format!("{step} returned {status}: {detail}"))
        }
    }
}

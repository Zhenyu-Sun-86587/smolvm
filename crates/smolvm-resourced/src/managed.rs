//! Durable launch provenance for guests with an explicitly declared block closure.
use crate::blocks::{BlockObject, BlockSpec};
use crate::catalog::{Catalog, Operation, VolumeHead};
use crate::ipc::{valid_id, Fault, Request, Result};
use crate::native_client::Launch;
use rusqlite::{params, OptionalExtension};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::net::Ipv4Addr;

#[derive(Clone, Debug, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Network {
    pub network_id: String,
    pub route_domain_id: String,
    pub cidr: String,
    pub mode: NetworkMode,
}

#[derive(Clone, Copy, Debug, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkMode {
    Native,
    FixedInternal,
}

impl Network {
    pub(crate) fn attachment_id(&self, instance: &str) -> String {
        key(instance, "net", 0)
    }

    pub(crate) fn fixed_route(&self) -> Option<(Ipv4Addr, Ipv4Addr, u8)> {
        (self.mode == NetworkMode::FixedInternal).then_some((
            Ipv4Addr::new(10, 0, 2, 15),
            Ipv4Addr::new(10, 0, 2, 2),
            24,
        ))
    }
}

#[derive(Clone, Debug, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Disk {
    pub attachment_id: String,
    pub device_id: String,
    pub role: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub generation_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub volume_id: Option<String>,
    pub read_only: bool,
}

#[derive(Clone, Debug, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Machine {
    pub name: String,
    #[serde(default, deserialize_with = "optional_hostname", skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    pub boot_profile: String,
    pub cpus: u8,
    pub memory_mib: u32,
    pub disks: Vec<Disk>,
    pub init: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<Network>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_policy: Option<crate::network_memberships::Membership>,
    /// Opt into the existing hot-add devices. This execution geometry has no
    /// compatible managed StatePoint reader in the parked runtime.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub live_compute_growth: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_fork_profile: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub trusted_memory_merge: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub hugepage_2mb: bool,
}
#[derive(Clone, Debug, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Device {
    #[serde(flatten)]
    pub disk: Disk,
    pub volume_id: String,
    pub head_id: Option<String>,
    pub capacity_bytes: u64,
    #[serde(default)]
    pub reattach: bool,
}
#[derive(Clone, Deserialize, Serialize)]
pub struct Plan {
    pub launch: Launch,
    pub machine: Machine,
    pub devices: Vec<Device>,
    pub grant_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restore: Option<Restore>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boot_environment: Option<crate::boot_environment::Attempt>,
}

impl Machine {
    pub(crate) fn use_attached_root_id(&mut self, devices: &[Device]) {
        // A fenced System restart can request a new root attachment ID while
        // reattaching the original slot. Keep the request for launch replay;
        // a capture or migration must use the identity the VMM actually opened.
        let (Some(root), Some(attached)) = (self.disks.first_mut(), devices.first()) else {
            return;
        };
        if self.boot_profile == "system-debian-v1"
            && root.device_id == "root"
            && root.role == "root"
            && root.volume_id.is_none()
            && attached.disk.device_id == root.device_id
            && attached.disk.role == root.role
            && attached.disk.read_only == root.read_only
            && attached.reattach
        {
            root.attachment_id.clone_from(&attached.disk.attachment_id);
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HotplugSlot {
    pub device_id: String,
    pub read_only: bool,
    pub position: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Restore {
    pub batch_id: String,
    pub capture_id: String,
    pub anchor: String,
    pub helper_digest: String,
    pub source_pivot: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub durable: Option<crate::managed_state_restore::Durable>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hotplug_slots: Vec<HotplugSlot>,
}
pub(crate) fn key(op: &str, label: &str, slot: usize) -> String {
    let digest = Sha256::digest(format!("{op}\0{label}\0{slot}").as_bytes());
    format!("{label}-{}", &hex::encode(digest)[..32])
}
pub fn machine_id(serve: &str, name: &str) -> String {
    format!("i-{serve}-{:x}", Sha256::digest(name.as_bytes()))
}
pub(crate) fn valid_hostname(name: &str) -> bool {
    let bytes = name.as_bytes();
    (1..=63).contains(&bytes.len())
        && bytes[0].is_ascii_alphanumeric()
        && bytes[bytes.len() - 1].is_ascii_alphanumeric()
        && bytes.iter().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

pub(crate) fn optional_hostname<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<String>, D::Error> {
    let name = Option::<String>::deserialize(d)?.filter(|name| !name.is_empty());
    if name.as_deref().is_some_and(|name| !valid_hostname(name)) {
        return Err(serde::de::Error::custom("invalid guest hostname"));
    }
    Ok(name)
}
pub(crate) fn console_incarnation(catalog: &Catalog, request: &Request) -> Result<Option<String>> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Input {
        instance_id: String,
        name: String,
    }
    let input: Input = request.payload()?;
    let serve = serve_id(&input.instance_id, &input.name)?;
    let route = request.route_id.as_deref().ok_or_else(|| Fault::invalid("missing runtime route"))?;
    let bundle = request.bundle_digest.as_deref().ok_or_else(|| Fault::invalid("missing runtime bundle"))?;
    Ok(catalog.db.query_row(
        "SELECT m.incarnation_id FROM managed_launches m JOIN operations o USING(operation_id)
        WHERE m.serve_instance=? AND m.machine_name=? AND o.instance_id=? AND o.route_id=? AND o.bundle_digest=?
        ORDER BY o.expected_execution_epoch DESC, o.rowid DESC LIMIT 1",
        params![serve, input.name, input.instance_id, route, bundle],
        |row| row.get(0),
    ).optional()?)
}

pub(crate) fn serve_id(instance: &str, name: &str) -> Result<String> {
    let id = instance
        .strip_prefix("i-")
        .and_then(|s| s.split_once('-'))
        .map(|(s, _)| s)
        .filter(|s| s.len() == 32 && s.bytes().all(|c| c.is_ascii_hexdigit()))
        .ok_or_else(|| Fault::invalid("missing isolated Serve identity"))?;
    if instance != machine_id(id, name) {
        return Err(Fault::invalid(
            "machine name does not match its execution scope",
        ));
    }
    Ok(id.to_string())
}
impl Machine {
    pub(crate) fn authorize_memory_merge(&self, db: &rusqlite::Connection, instance: &str) -> Result<()> {
        if self.trusted_memory_merge {
            crate::trusted_memory::authorize(db, true, self.kernel_cow(), &serve_id(instance, &self.name)?)?;
        }
        Ok(())
    }

    pub(crate) fn select_memory_options(&mut self, db: &rusqlite::Connection, serve: &str, requested: Option<bool>) -> Result<()> {
        let options = crate::memory_options::Options::read(db)?;
        let auto = !self.kernel_cow() && options.trusted_ksm &&
            (self.trusted_memory_merge || options.auto_enroll
                || std::env::var("SMOLVM_WORKER_KSM_ENROLL_SERVE").is_ok_and(|id| id == serve));
        self.trusted_memory_merge = match requested {
            Some(true) => {
                crate::trusted_memory::authorize(db, true, self.kernel_cow(), serve)?;
                true
            }
            Some(false) => false,
            None => auto && crate::trusted_memory::domain(db, Some(serve))? == Some(serve),
        };
        self.hugepage_2mb = options.hugepage_2mb
            && !self.trusted_memory_merge
            && (!self.kernel_cow() || crate::managed_kernel_cow::pmd_supported());
        Ok(())
    }

    pub fn kernel_cow(&self) -> bool {
        self.memory_fork_profile.as_deref() == Some(smolvm_runtime_protocol::kernel_cow::PROFILE)
    }

    pub(crate) fn devices(
        &self,
        c: &Catalog,
        op: &str,
        route: &str,
        bundle: &str,
        expected: &crate::ipc::Expected,
    ) -> Result<Vec<Device>> {
        if !valid_id(&self.name)
            || self.cpus == 0
            || self.memory_mib < 64
            || !matches!(self.boot_profile.as_str(), "oci-v1" | "system-debian-v1")
            || self.memory_fork_profile.is_some() && (!self.kernel_cow() || self.live_compute_growth)
            || self.live_compute_growth
                && (!cfg!(target_arch = "x86_64")
                    || self.boot_profile != "system-debian-v1"
                    || self.cpus > 16)
            || !self.init.starts_with('/')
            || self.init.as_bytes().contains(&0)
            || self.init.len() > 1024
            || (self.boot_profile == "system-debian-v1"
                && !matches!(self.init.as_str(), "/sbin/init" | "/lib/systemd/systemd"))
            || self.args.len() > 64
            || self
                .args
                .iter()
                .any(|a| a.len() > 2048 || a.as_bytes().contains(&0))
        {
            return Err(Fault::invalid(
                "invalid managed boot profile, resources or Guest executable",
            ));
        }
        if self.disks.is_empty() || self.disks.len() > 16 || self.disks[0].role != "root" {
            return Err(Fault::invalid(
                "managed boot requires a root disk in the first slot",
            ));
        }
        let original:Option<String>=c.db.query_row(
            "SELECT m.operation_id FROM managed_launches m JOIN operations o USING(operation_id) WHERE o.instance_id=? AND o.phase='COMPLETED' ORDER BY o.expected_execution_epoch DESC LIMIT 1",
            [&expected.instance_id],|r|r.get(0)).optional()?;
        let previous = original
            .map(|id| plan(c, &c.operation(&id)?))
            .transpose()?
            .flatten();
        if previous
            .as_ref()
            .is_some_and(|p| p.machine.network != self.network)
        {
            return Err(Fault::new(
                "E_NETWORK_ATTACHMENT_CONFLICT",
                "managed network changes require a separate attachment operation",
            ));
        }
        let mut disks = self.disks.clone();
        if let Some(previous) = previous.as_ref() {
            let preserved_root = previous.restore.is_some() || crate::machine_migration::has_committed_target(
                c, &previous.launch.operation_id,
            )?;
            if self.boot_profile == "system-debian-v1" && preserved_root {
                let declared = &disks[0];
                let captured = previous.machine.disks.first()
                    .ok_or_else(|| Fault::new("E_CATALOG", "restored System has no root declaration"))?;
                if declared.device_id == "root" && declared.device_id == captured.device_id
                    && declared.role == captured.role && declared.read_only == captured.read_only
                    && declared.volume_id.is_none() && captured.volume_id.is_none()
                    && valid_id(&declared.attachment_id)
                {
                    let closure = c.block_closure(&captured.generation_id)?;
                    if declared.generation_id == captured.generation_id || closure.last().is_some_and(
                        |base| base.spec.resource_id == declared.generation_id
                    ) {
                        // System's launch template cites the installed base.
                        // Continue the stopped target's captured root slot and head.
                        disks[0] = captured.clone();
                    }
                }
            }
            let mut intrinsic = Vec::new();
            for (old, device) in previous.machine.disks.iter().zip(&previous.devices) {
                if old.volume_id.is_some() {
                    continue;
                }
                // An independent restore keeps the capture's wire slot IDs.
                // Its product attachment can be edited after a fenced stop.
                let product: bool = c.db.query_row(
                    "SELECT EXISTS(SELECT 1 FROM product_volume_attachments
                     WHERE volume_id=? AND instance_id=? AND device_key=?)",
                    params![device.volume_id, expected.instance_id, old.device_id],
                    |row| row.get(0),
                )?;
                if !product {
                    intrinsic.push(old);
                }
            }
            if previous.machine.boot_profile != self.boot_profile
                || intrinsic.into_iter().ne(disks.iter().filter(|d| d.volume_id.is_none()))
            {
                return Err(Fault::new(
                    "E_VOLUME_CONFLICT",
                    "different block attachments require a separate volume operation",
                ));
            }
        }
        let mut attachments = HashSet::new();
        let mut ids = HashSet::new();
        let mut volumes = HashSet::new();
        let mut layers = HashSet::new();
        let mut devices = Vec::new();
        for (i, disk) in disks.iter().enumerate() {
            let prior_root = if i == 0 && self.boot_profile == "system-debian-v1"
                && disk.device_id == "root" && disk.volume_id.is_none()
            {
                previous.as_ref().and_then(|plan| plan.devices.first())
                    .filter(|device| device.disk.device_id == disk.device_id)
            } else {
                None
            };
            let attachment_id = prior_root.map_or(&disk.attachment_id, |device| &device.disk.attachment_id);
            if ![&disk.device_id, &disk.attachment_id]
                .iter()
                .all(|v| valid_id(v))
                || !ids.insert(&disk.device_id)
                || !attachments.insert(attachment_id)
                || !(i == 0
                    || matches!(disk.role.as_str(), "data" | "overlay" | "cache" | "storage"))
            {
                return Err(Fault::invalid("duplicate or invalid managed disk slot"));
            }
            if let Some(volume) = disk.volume_id.as_deref() {
                if !disk.generation_id.is_empty() || !valid_id(volume) || !volumes.insert(volume) {
                    return Err(Fault::invalid("invalid or duplicate reserved volume"));
                }
                let (device, closure) = crate::product_volumes::launch_device(
                    c,
                    route,
                    bundle,
                    &expected.instance_id,
                    expected.execution_epoch + 1,
                    disk,
                    volume,
                )?;
                layers.extend(closure.into_iter().map(|layer| layer.spec.resource_id));
                devices.push(device);
                continue;
            }
            if !valid_id(&disk.generation_id) {
                return Err(Fault::invalid(
                    "managed disk requires a generation or reserved volume",
                ));
            }
            let closure = c.block_closure(&disk.generation_id)?;
            let base = &closure[0].spec;
            if base.mutable() {
                return Err(Fault::new(
                    "E_VOLUME_WRITER_CONFLICT",
                    "source disk generation is writable",
                ));
            }
            for layer in &closure {
                layers.insert(layer.spec.resource_id.clone());
            }
            let old = prior_root.or_else(|| previous.as_ref().and_then(|plan| {
                plan.devices.iter().find(|device| device.disk.attachment_id == disk.attachment_id)
            }));
            let volume_id = old
                .map(|d| d.volume_id.clone())
                .unwrap_or_else(|| key(op, "volume", i));
            let mut active = disk.clone();
            active.attachment_id = attachment_id.clone();
            let (head_id, reattach) = if disk.read_only {
                (None, false)
            } else if old.is_some() {
                let id: String =
                    c.db.query_row(
                        "SELECT head_resource_id FROM volume_heads WHERE volume_id=?",
                        [&volume_id],
                        |r| r.get(0),
                    )
                    .optional()?
                    .ok_or_else(|| {
                        Fault::new(
                            "E_RESOURCE_UNAVAILABLE",
                            "managed volume lost its current head",
                        )
                    })?;
                let current = c.block_closure(&id)?;
                let head = &current[0].spec;
                if !head.mutable()
                    || head.volume_id.as_deref() != Some(&volume_id)
                    || head.capacity_bytes != base.capacity_bytes
                {
                    return Err(Fault::new(
                        "E_VOLUME_CONFLICT",
                        "current managed volume does not match its durable attachment",
                    ));
                }
                active.generation_id = head
                    .backing_id
                    .clone()
                    .ok_or_else(|| Fault::invalid("managed head has no immutable backing"))?;
                for l in current {
                    layers.insert(l.spec.resource_id);
                }
                (Some(id), true)
            } else {
                (Some(key(op, "head", i)), false)
            };
            if let Some(id) = &head_id {
                layers.insert(id.clone());
            }
            devices.push(Device {
                disk: active,
                volume_id,
                head_id,
                capacity_bytes: base.capacity_bytes,
                reattach,
            });
        }
        crate::product_volumes::require_launch_set(c, route, &expected.instance_id, volumes.len())?;
        if layers.len() > crate::ipc::MAX_FDS {
            return Err(Fault::new(
                "E_RESOURCE_LIMIT",
                "disk descriptor set exceeds the packet limit",
            ));
        }
        Ok(devices)
    }
}
impl Plan {
    pub fn network_attachment_id(&self) -> Option<String> {
        self.machine
            .network
            .as_ref()
            .map(|network| network.attachment_id(&self.launch.execution.instance_id))
    }

    pub(crate) fn heads(&self) -> Vec<VolumeHead> {
        self.devices
            .iter()
            .filter_map(|d| {
                d.head_id.as_ref().map(|id| VolumeHead {
                    volume_id: d.volume_id.clone(),
                    head_resource_id: id.clone(),
                })
            })
            .collect()
    }
    pub(crate) fn head_spec(&self, resource: &str) -> Option<BlockSpec> {
        self.devices
            .iter()
            .find(|dev| dev.head_id.as_deref() == Some(resource))
            .map(|dev| BlockSpec {
                resource_id: resource.to_owned(),
                capacity_bytes: dev.capacity_bytes,
                volume_id: Some(dev.volume_id.clone()),
                backing_id: Some(dev.disk.generation_id.clone()),
                content_sha256: None,
                sealed: false,
            })
    }
}
pub(crate) fn machine(c: &Catalog, id: &str, phase: &str) -> Result<Option<Machine>> {
    let spec: Option<String> = c.db.query_row(
        "SELECT spec_json FROM managed_launches JOIN operations USING(operation_id) WHERE operation_id=? AND phase=?",
        params![id, phase], |row| row.get(0),
    ).optional()?;
    spec.map(|spec| serde_json::from_str(&spec)).transpose().map_err(|e| Fault::new("E_CATALOG", e.to_string()))
}

pub(crate) fn plan(c: &Catalog, op: &Operation) -> Result<Option<Plan>> {
    let row:Option<(String,String,String)>=c.db.query_row("SELECT incarnation_id,spec_json,devices_json FROM managed_launches WHERE operation_id=?",
        [&op.operation_id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional()?;
    row.map(|(inc, spec, devices)| {
        Ok(Plan {
            launch: Launch {
                operation_id: op.operation_id.clone(),
                request_digest: op.request_digest.clone(),
                execution: crate::ipc::Expected {
                    instance_id: op.instance_id.clone(),
                    incarnation_id: Some(inc),
                    execution_epoch: op.expected_execution_epoch + 1,
                },
            },
            machine: serde_json::from_str(&spec)
                .map_err(|e| Fault::new("E_CATALOG", e.to_string()))?,
            devices: serde_json::from_str(&devices)
                .map_err(|e| Fault::new("E_CATALOG", e.to_string()))?,
            grant_id: key(&op.operation_id, "grant", 0),
            boot_environment: crate::boot_environment::attempt(&c.db, &op.operation_id)?,
            restore: match crate::managed_state_restore::plan(c, op)? {
                Some(restore) => Some(restore),
                None => crate::managed_fork::restore(c, &op.operation_id)?,
            },
        })
    })
    .transpose()
}
pub(crate) fn submit(c: &mut Catalog, r: &Request, machine: Machine) -> Result<Operation> {
    submit_with_environment(c, r, machine, None)
}

pub(crate) fn submit_with_environment(c: &mut Catalog, r: &Request, mut machine: Machine, environment: Option<crate::boot_environment::Attempt>) -> Result<Operation> {
    let (id, _) = r.operation()?;
    let (route, bundle, expected) = r.scope()?;
    if route != "deep" || expected.incarnation_id.is_some() || expected.execution_epoch == i64::MAX
    {
        return Err(Fault::new(
            "E_STALE_EXECUTION",
            "managed launch needs an unoccupied epoch",
        ));
    }
    let serve = serve_id(&expected.instance_id, &machine.name)?;
    let raw_machine = r.payload.get("machine").unwrap_or(&r.payload);
    let requested_merge = raw_machine.get("trusted_memory_merge").and_then(|v| v.as_bool());
    if environment.is_some() && machine.boot_profile != "system-debian-v1" {
        return Err(Fault::invalid("boot environment requires the managed System profile"));
    }
    let existing = match c.operation(id) {
        Ok(existing) => Some(existing),
        Err(e) if e.code == "E_NOT_FOUND" => None,
        Err(e) => return Err(e),
    };
    if let Some(existing) = existing {
        let original = plan(c, &existing)?.ok_or_else(|| {
            Fault::new(
                "E_IDEMPOTENCY_CONFLICT",
                "operation already belongs to another handler",
            )
        })?;
        machine.hugepage_2mb = original.machine.hugepage_2mb;
        if requested_merge.is_none() {
            machine.trusted_memory_merge = original.machine.trusted_memory_merge;
        }
        if original.machine != machine || original.boot_environment != environment {
            return Err(Fault::new(
                "E_IDEMPOTENCY_CONFLICT",
                "managed launch profile changed",
            ));
        }
        return c.begin(r, "launch");
    }
    let (epoch, incarnation, active) = crate::catalog::binding(&c.db, route, &expected.instance_id)?;
    if epoch != expected.execution_epoch || incarnation.is_some() {
        return Err(Fault::new("E_STALE_EXECUTION", "managed launch binding changed"));
    }
    if active.is_some() {
        return Err(Fault::new("E_OPERATION_IN_PROGRESS", "this instance already has an active operation"));
    }
    if crate::statepoint_catalog::retained_statepoint(&c.db, route, &expected.instance_id, epoch)?.is_some() {
        return Err(Fault::new("E_STATE_CONFLICT", "a saved execution requires StatePoint restore"));
    }
    if epoch > 0 && crate::bundle_upgrade::stopped_owner(&c.db, route, &expected.instance_id, epoch)? != bundle {
        return Err(Fault::new("E_STALE_EXECUTION", "stopped execution belongs to another bundle"));
    }
    let devices = machine.devices(c, id, route, bundle, expected)?;
    machine.select_memory_options(&c.db, &serve, requested_merge)?;
    if machine.kernel_cow() {
        crate::managed_kernel_cow::require_worker(bundle)?;
    }
    if let Some(network) = &machine.network {
        c.register_private_network(&crate::network_catalog::RegisterNetwork {
            network_id: network.network_id.clone(),
            route_domain_id: network.route_domain_id.clone(),
            cidr: network.cidr.clone(),
        })?;
    }
    let storage = devices
        .iter()
        .filter(|d| !d.disk.read_only)
        .try_fold(0u64, |count, dev| count.checked_add(dev.capacity_bytes))
        .ok_or_else(|| Fault::new("E_RESOURCE_LIMIT", "disk budget overflow"))?;
    let capacity = crate::admission::Capacity {
        vcpus: machine.cpus.into(),
        memory_mib: machine.memory_mib.into(),
        storage_bytes: storage,
    };
    let spec = serde_json::to_string(&machine).map_err(|e| Fault::invalid(e.to_string()))?;
    let encoded = serde_json::to_string(&devices).map_err(|e| Fault::invalid(e.to_string()))?;
    let incarnation = key(id, "vmm", 0);
    c.begin_with(r,"launch",|tx|{
        crate::admission::reserve(tx,id,&expected.instance_id,capacity)?;
        if let Some(policy) = &machine.network_policy {
            crate::network_memberships::seed(tx, &expected.instance_id, policy)?;
        }
        if let Some(environment) = environment.as_ref() {
            crate::boot_environment::record(tx, id, environment)?;
        }
        tx.execute("INSERT INTO managed_launches(operation_id,incarnation_id,serve_instance,machine_name,spec_json,devices_json,vcpus,memory_mib)
            VALUES(?,?,?,?,?,?,?,?)",params![
            id,incarnation,serve,machine.name,spec,encoded,machine.cpus,machine.memory_mib])?;
        for device in &devices {
            tx.execute("INSERT OR IGNORE INTO root_refs(owner_kind,owner_id,resource_id,state,revision,created_by_operation)
                VALUES('operation',?,?,'active',1,?)",params![id,device.disk.generation_id,id])?;
            if device.reattach {
                let head = device.head_id.as_ref().ok_or_else(|| Fault::invalid("missing reattached head"))?;
                tx.execute("INSERT OR IGNORE INTO root_refs(owner_kind,owner_id,resource_id,state,revision,created_by_operation)
                    VALUES('operation',?,?,'active',1,?)",params![id,head,id])?;
            }
        }
        Ok(())
    })
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PendingLaunch {
    pub plan: Plan,
    pub current: crate::ipc::Expected,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preparation: Option<crate::migration_preparation::Preparation>,
}

pub(crate) fn pending(c: &Catalog, serve: &str, bundle: &str) -> Result<Vec<PendingLaunch>> {
    if serve.len() != 32 || !serve.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Err(Fault::invalid("invalid Serve identity"));
    }
    let mut q = c.db.prepare(
        "SELECT m.operation_id,o.instance_id,b.incarnation_id,b.execution_epoch,m.incarnation_id
        FROM managed_launches m JOIN operations o USING(operation_id)
        JOIN instance_bindings b ON b.route_id=o.route_id AND b.instance_id=o.instance_id
          AND b.active_operation_id=o.operation_id
        WHERE m.serve_instance=? AND o.bundle_digest=? AND o.phase='NEW'
          AND NOT EXISTS (SELECT 1 FROM machine_migrations mm WHERE mm.native_operation_id=o.operation_id
            AND (mm.state IN ('aborting','aborted') OR (o.kind='launch' AND mm.decision_json IS NULL)))
          AND NOT (o.kind='launch' AND EXISTS (
            SELECT 1 FROM network_transfer_guards g LEFT JOIN network_transfers t USING(operation_id)
            WHERE g.operation_id=o.operation_id AND coalesce(t.phase,'')<>'committed'))
          AND ((SELECT NOT recovering FROM worker_state) OR EXISTS (
              SELECT 1 FROM executions e WHERE e.incarnation_id=m.incarnation_id
                AND e.last_operation_id=o.operation_id AND e.instance_id=o.instance_id
                AND e.route_id=o.route_id AND e.bundle_digest=o.bundle_digest
                AND e.execution_epoch=o.expected_execution_epoch+1))
        ORDER BY m.rowid",
    )?;
    let attempts = q.query_map(params![serve, bundle], |r| {
        Ok((r.get::<_, String>(0)?, crate::ipc::Expected {
            instance_id: r.get(1)?, incarnation_id: r.get(2)?, execution_epoch: r.get(3)?,
        }, r.get::<_, String>(4)?))
    })?;
    let mut launches = Vec::new();
    for attempt in attempts {
        let (id, current, target) = attempt?;
        if current.incarnation_id.is_none() && live_claim(c, &id)?.is_some() {
            continue;
        }
        if current.incarnation_id.as_ref().is_some_and(|incarnation| incarnation != &target) {
            return Err(Fault::new("E_STALE_EXECUTION", "active incarnation differs from pending launch"));
        }
        let plan = plan(c, &c.operation_head(&id)?)?.ok_or_else(|| Fault::invalid("missing managed launch"))?;
        let preparation = crate::migration_preparation::lookup(c, &id)?;
        launches.push(PendingLaunch { plan, current, preparation });
    }
    Ok(launches)
}
#[derive(Deserialize, Serialize)]
pub struct DiskSet {
    pub device: Device,
    pub layers: Vec<BlockObject>,
}

/// Resolve only the current boot's exact pre-registration process.
pub(crate) fn live_claim(c: &Catalog, op: &str) -> Result<Option<(i32, i64)>> {
    let row: Option<(Option<i32>, Option<i64>)> =
        c.db.query_row(
            "SELECT claim_pid,claim_start FROM managed_launches WHERE operation_id=?
             AND claim_boot=(SELECT host_boot_id FROM worker_state)",
            [op],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let Some((pid, start)) = row else {
        return Ok(None);
    };
    let claim = pid.zip(start)
        .ok_or_else(|| Fault::new("E_CATALOG", "incomplete managed process claim"))?;
    let exited = crate::worker::recorded_process_exited(claim.0, claim.1)
        .map_err(|e| Fault::new("E_FENCE_UNPROVEN", e.to_string()))?;
    Ok((!exited).then_some(claim))
}

/// Persist the exact pre-registration process across Worker and Serve restarts.
pub(crate) fn claim(c: &Catalog, op: &str, boot: &str, pid: i32, start: i64) -> Result<()> {
    if let Some(previous) = live_claim(c, op)? {
        if previous == (pid, start) {
            return Ok(());
        }
        return Err(Fault::new(
            "E_OPERATION_IN_PROGRESS",
            "previous launch process still exists",
        ));
    }
    c.db.execute(
        "UPDATE managed_launches SET claim_boot=?,claim_pid=?,claim_start=? WHERE operation_id=?",
        params![boot, pid, start, op],
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::Machine;
    use serde_json::json;

    #[test]
    fn launch_spec_round_trips_valid_hostnames_and_keeps_legacy_specs_unchanged() {
        let legacy = json!({
            "name":"sbox_slot", "boot_profile":"oci-v1", "cpus":1, "memory_mib":64,
            "disks":[], "init":"/bin/sh", "args":[]
        });
        let mut input = legacy.clone();
        let parse = |input| serde_json::from_value::<Machine>(input);
        assert_eq!(serde_json::to_value(parse(input.clone()).unwrap()).unwrap(), legacy);
        input["hostname"] = json!("");
        assert_eq!(serde_json::to_value(parse(input.clone()).unwrap()).unwrap(), legacy);
        for host in ["x", "brisk-ridge-fork", &"a".repeat(63)] {
            input["hostname"] = json!(host);
            assert_eq!(serde_json::to_value(parse(input.clone()).unwrap()).unwrap(), input);
        }
        for host in ["-first", "last-", "a.b", "a_b", "A", "é", &"a".repeat(64)] {
            input["hostname"] = json!(host);
            assert!(parse(input.clone()).is_err(), "{host}");
        }
    }
}

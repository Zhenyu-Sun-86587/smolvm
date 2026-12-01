//! Recover the original RAM reader of a committed durable restore.

use super::Worker;
use crate::catalog::Execution;
use crate::escrow_catalog::LeaseRecord;
use crate::grants::fence_unproven;
use crate::ipc::{Fault, Result};
use crate::native_control::Endpoint;
use crate::statepoint_capture::host_io;
use crate::statepoint_store::{self, DiskStamp};
use rusqlite::params;
use std::fs::File;
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;

fn exact_reader(file: &File, stamp: &DiskStamp, links: u64) -> io::Result<bool> {
    let flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFL) };
    let meta = file.metadata()?;
    Ok(flags >= 0 && flags & (libc::O_PATH | libc::O_ACCMODE) == libc::O_RDONLY
        && meta.is_file() && meta.nlink() == links && meta.mode() & 0o222 == 0
        && statepoint_store::file_stamp(file)? == *stamp)
}

fn corrupt(error: io::Error) -> Fault {
    Fault::new("E_STATEPOINT_CORRUPT", error.to_string())
}

impl Worker {
    pub(super) fn recover_statepoint_reader(
        &mut self,
        execution: &Execution,
        lease: &LeaseRecord,
        capture: &str,
        reader_identity: Option<&str>,
    ) -> Result<()> {
        let fail =
            || fence_unproven("durable reader does not belong to a committed StatePoint restore");
        if lease.incarnation_id != execution.incarnation_id
            || lease.operation_id != execution.last_operation_id
            || lease.delivered != 2
            || lease.state != "unknown"
        {
            return Err(fail());
        }
        self.verify_live_execution(execution)?;
        let operation = self.catalog.operation(&lease.operation_id)?;
        let activation = self.catalog.activation(&lease.operation_id)?;
        let (point, source) = crate::managed_state_restore::source(
            &self.catalog,
            &execution.route_id,
            &execution.bundle_digest,
            capture,
        )?;
        if operation.kind != "restore_target"
            || operation.phase != "COMPLETED"
            || !activation.matches(execution)
            || activation.phase != "released"
            || activation.decision != "commit"
            || activation.binding.input.capture_resource_id != lease.resource_id
            || activation.binding.input.capture_anchor != point.point.capture_anchor
            || point.point.representation_id != lease.resource_id
        {
            return Err(fail());
        }
        let directory = self.statepoints.directory();
        let manifest = statepoint_store::read(
            directory,
            &point.point,
            &source.bundle_digest,
            &source.operation_id,
        )
        .map_err(corrupt)?;
        if point.manifest_digest.as_deref() != Some(manifest.digest().map_err(corrupt)?.as_str()) {
            return Err(Fault::new(
                "E_STATEPOINT_CORRUPT",
                "durable StatePoint restore manifest changed",
            ));
        }

        let stamp: DiskStamp = serde_json::from_str(reader_identity.ok_or_else(fail)?)
            .map_err(|error| Fault::new("E_CATALOG", error.to_string()))?;
        if stamp.bytes != point.point.memory_bytes().map_err(corrupt)? {
            return Err(fail());
        }
        let identity = (stamp.device, stamp.inode, stamp.bytes);
        let links = u64::from(manifest.is_local());
        let endpoint = Endpoint::load(&self.catalog.db, &execution.incarnation_id, &self.boot)?;
        let files = endpoint
            .recover_descriptors("reader", &[identity])?
            .ok_or_else(|| {
                fence_unproven("the original VMM did not return its StatePoint RAM reader")
            })?;
        let [file] = <[_; 1]>::try_from(files).map_err(|_| fail())?;
        let file = File::from(file);
        if !exact_reader(&file, &stamp, links).map_err(host_io)? {
            return Err(fail());
        }
        statepoint_store::verify_retained_ram(directory, &manifest, &file).map_err(corrupt)?;
        if !exact_reader(&file, &stamp, links).map_err(host_io)? {
            return Err(fail());
        }
        self.verify_live_execution(execution)?;

        if self.catalog.db.execute(
            "UPDATE fd_leases SET state='attached', revision=revision+1
             WHERE lease_id=? AND operation_id=? AND incarnation_id=? AND resource_id=?
             AND state='unknown' AND delivered=2 AND revision=?",
            params![
                lease.lease_id,
                lease.operation_id,
                execution.incarnation_id,
                lease.resource_id,
                lease.revision
            ],
        )? != 1
        {
            return Err(Fault::new(
                "E_STALE_REVISION",
                "StatePoint lease changed during recovery",
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retained_reader_requires_the_issued_immutable_inode() {
        use std::os::unix::fs::PermissionsExt;
        let directory = tempfile::tempdir().unwrap();
        let open = |name| {
            let path = directory.path().join(name);
            std::fs::write(&path, "same data").unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o400)).unwrap();
            let file = File::open(&path).unwrap();
            std::fs::remove_file(&path).unwrap();
            file
        };
        let issued = open("issued");
        let other = open("other");
        let stamp = statepoint_store::file_stamp(&issued).unwrap();
        assert!(exact_reader(&issued, &stamp, 0).unwrap());
        assert!(!exact_reader(&issued, &stamp, 1).unwrap());
        assert!(!exact_reader(&other, &stamp, 0).unwrap());
    }
}

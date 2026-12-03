//! The SQLite row stores only overrides. An untouched option follows its deployment setting.
use crate::ipc::{Fault, Result};
use rusqlite::{params, Connection};
use serde_json::Value;
use smolvm_runtime_protocol::memory_options::{MemoryOptionsStatus, SetMemoryOptions};
use std::{env, fs, path::Path};

pub(crate) const SCHEMA: &str = "
    CREATE TABLE IF NOT EXISTS worker_memory_options (
        singleton INTEGER PRIMARY KEY CHECK (singleton=1),
        hugepage_2mb INTEGER CHECK (hugepage_2mb IN (0,1)),
        trusted_ksm INTEGER CHECK (trusted_ksm IN (0,1))
    );
    INSERT OR IGNORE INTO worker_memory_options(singleton) VALUES(1);";

#[derive(Clone, Copy)]
pub(crate) struct Options {
    pub hugepage_2mb: bool,
    pub trusted_ksm: bool,
    pub auto_enroll: bool,
}

fn deployment_flag(name: &str) -> Result<Option<bool>> {
    match env::var(name) {
        Ok(value) if value == "1" || value.eq_ignore_ascii_case("true") => Ok(Some(true)),
        Ok(value) if value == "0" || value.eq_ignore_ascii_case("false") => Ok(Some(false)),
        Err(env::VarError::NotPresent) => Ok(None),
        _ => Err(Fault::invalid(format!(
            "{name} must be 0, 1, false or true"
        ))),
    }
}

impl Options {
    pub fn read(db: &Connection) -> Result<Self> {
        let (huge, trusted): (Option<bool>, Option<bool>) = db.query_row(
            "SELECT hugepage_2mb,trusted_ksm FROM worker_memory_options WHERE singleton=1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        let trusted = match trusted {
            Some(value) => Some(value),
            None => deployment_flag("SMOLVM_WORKER_KSM_TRUSTED")?,
        };
        Ok(Self {
            hugepage_2mb: match huge {
                Some(value) => value,
                None => deployment_flag("SMOLVM_WORKER_HUGEPAGE_2MB")?.unwrap_or(false),
            },
            auto_enroll: trusted == Some(true),
            trusted_ksm: trusted
                .unwrap_or_else(|| env::var_os("SMOLVM_WORKER_KSM_TRUSTED_SERVE").is_some()),
        })
    }

    pub fn update(db: &Connection, patch: &SetMemoryOptions) -> Result<()> {
        db.execute(
            "UPDATE worker_memory_options SET hugepage_2mb=coalesce(?1,hugepage_2mb),
            trusted_ksm=coalesce(?2,trusted_ksm) WHERE singleton=1",
            params![patch.hugepage_2mb, patch.trusted_ksm],
        )?;
        Ok(())
    }

    pub fn status(self, ksm_status: String) -> MemoryOptionsStatus {
        let ksm = Path::new("/sys/kernel/mm/ksm");
        let count = |name| {
            fs::read_to_string(ksm.join(name))
                .ok()?
                .trim()
                .parse::<u64>()
                .ok()
        };
        MemoryOptionsStatus {
            hugepage_2mb_enabled: self.hugepage_2mb,
            trusted_ksm_enabled: self.trusted_ksm,
            thp_available: Path::new("/sys/kernel/mm/transparent_hugepage/enabled").is_file(),
            kernel_cow_pmd_supported: crate::managed_kernel_cow::pmd_supported(),
            ksm_available: ksm.join("run").is_file(),
            ksm_active: count("run") == Some(1),
            pages_sharing: count("pages_sharing").unwrap_or(0),
            ksm_status,
        }
    }
}

pub(crate) fn extend_health(db: &Connection, mut health: Value) -> Result<Value> {
    let status = Options::read(db)?.status(String::new());
    health["hugepage_2mb_enabled"] = status.hugepage_2mb_enabled.into();
    health["trusted_ksm_enabled"] = status.trusted_ksm_enabled.into();
    health["thp_available"] = status.thp_available.into();
    health["kernel_cow_pmd_supported"] = status.kernel_cow_pmd_supported.into();
    health["ksm_available"] = status.ksm_available.into();
    Ok(health)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn partial_updates_preserve_unset_and_explicit_false_across_restart() {
        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join("catalog");
        let db = Connection::open(&file).unwrap();
        db.execute_batch(SCHEMA).unwrap();
        Options::update(
            &db,
            &SetMemoryOptions {
                hugepage_2mb: Some(true),
                trusted_ksm: None,
            },
        )
        .unwrap();
        let legacy: Option<bool> = db
            .query_row("SELECT trusted_ksm FROM worker_memory_options", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(legacy, None);
        Options::update(
            &db,
            &SetMemoryOptions {
                hugepage_2mb: None,
                trusted_ksm: Some(false),
            },
        )
        .unwrap();
        drop(db);
        let db = Connection::open(file).unwrap();
        db.execute_batch(SCHEMA).unwrap();
        let options = Options::read(&db).unwrap();
        assert!(options.hugepage_2mb && !options.trusted_ksm && !options.auto_enroll);
    }
}

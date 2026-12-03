//! Host-wide WorkerResource/1 advanced memory settings.
use serde::{Deserialize, Serialize};

#[derive(Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SetMemoryOptions {
    pub hugepage_2mb: Option<bool>,
    pub trusted_ksm: Option<bool>,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct MemoryOptionsStatus {
    pub hugepage_2mb_enabled: bool,
    pub trusted_ksm_enabled: bool,
    pub thp_available: bool,
    pub kernel_cow_pmd_supported: bool,
    pub ksm_available: bool,
    pub ksm_active: bool,
    pub pages_sharing: u64,
    pub ksm_status: String,
}

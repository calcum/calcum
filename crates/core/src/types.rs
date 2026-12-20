//! Core Calcum v0.4 data structures (`no_std + alloc`).

use alloc::string::String;
use alloc::vec::Vec;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum WorkerProfile {
    LinuxOci,
    ColabEphemeral,
    ChaosUnikernel,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionMode {
    Local,
    HubAssigned,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RunStatus {
    Converged,
    FailedConvergence,
    InvalidPhysics,
    Timeout,
    EngineError,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct InvalidReason {
    pub code: String,
    pub field: String,
    pub threshold: Option<f64>,
    pub observed: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct FailureDiagnostics {
    pub last_scf_iter: Option<u32>,
    pub exit_code: Option<i32>,
    pub stderr_tail_sha256: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ArtifactDescriptor {
    pub role: String,
    pub media_type: String,
    pub sha256: String,
    pub size_bytes: u64,
    pub uri: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct UpfHeaderMeta {
    pub element: String,
    pub functional: String,
    pub z_valence: f64,
    pub pseudo_type: String,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct SpeciesSpec {
    pub species: String,
    pub element: String,
    pub upf_id: String,
    pub starting_magnetization: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct SiteSpec {
    pub site_id: String,
    pub species: String,
    pub frac: [f64; 3],
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct StructureSpec {
    pub formula_canonical: String,
    pub formula_units_per_cell: u32,
    pub space_group_expected: String,
    pub cell_convention: String,
    pub coord_convention: String,
    pub cell_ang: [[f64; 3]; 3],
    pub species: Vec<SpeciesSpec>,
    pub sites: Vec<SiteSpec>,
}

//! Core Calcum v0.4 data structures (`no_std + alloc`).

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::crypto::HybridSignature;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum WorkerProfile {
    LinuxBwrap,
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
pub struct UpfPin {
    pub upf_id: String,
    pub filename: String,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct HubbardElementTerm {
    pub manifold: String,
    pub u_ev: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ProtocolSpec {
    pub schema_version: String,
    pub engine: String,
    pub engine_version: String,
    pub allowed_runtime_classes: Vec<String>,
    pub functional: String,
    pub ecutwfc_ry: f64,
    pub ecutrho_ry: f64,
    pub conv_thr_ry: f64,
    pub occupations: String,
    pub smearing: Option<String>,
    pub degauss_ry: Option<f64>,
    pub energy_definition: String,
    pub nspin: u8,
    pub restart_mode: String,
    pub startingwfc: String,
    pub startingpot: String,
    pub disk_io: String,
    pub wf_collect: bool,
    pub mixing_mode: String,
    pub mixing_beta: f64,
    pub diagonalization: String,
    pub nosym: bool,
    pub noinv: bool,
    pub tot_magnetization_mode: String,
    pub nbnd_policy: String,
    pub hubbard_projector: Option<String>,
    pub hubbard_terms_by_element: BTreeMap<String, HubbardElementTerm>,
    pub upf_registry_version: String,
    pub upf_registry_sha256: String,
    pub upf_by_element: BTreeMap<String, UpfPin>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ResourceSpec {
    pub tier: u8,
    pub min_cpu: u32,
    pub min_ram_gb: u32,
    pub device_class: String,
    pub timeout_s: u32,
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

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct QeParameters {
    pub kgrid: [u32; 3],
    pub kshift: [u8; 3],
    pub electron_maxstep: u32,
    pub tprnfor: bool,
    pub tstress: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct WorkUnitSpec {
    pub schema_version: String,
    pub engine: String,
    pub task: String,
    pub protocol_id: String,
    pub depends_on: Vec<String>,
    pub resources: ResourceSpec,
    pub structure: StructureSpec,
    pub parameters: QeParameters,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct QeObservables {
    pub nat: u32,
    pub formula_units_per_cell: u32,
    pub species_order: Vec<String>,
    pub scf_converged: bool,
    pub scf_iterations: u32,
    pub e_tot_ev: f64,
    pub e_ev_per_atom: f64,
    pub e_ev_per_fu: f64,
    pub smearing_ts_ev: f64,
    pub max_force_component_ev_a: f64,
    pub forces_ev_a: Vec<[f64; 3]>,
    pub stress_kbar: [[f64; 3]; 3],
    pub pressure_kbar: f64,
    pub total_magnetization_mu_b: f64,
    pub absolute_magnetization_mu_b: f64,
    pub site_magnetization_mu_b: BTreeMap<String, f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct EvidenceBundle {
    pub schema_version: String,
    pub engine: String,
    pub task: String,
    pub execution_mode: ExecutionMode,
    pub assignment_id: Option<String>,
    pub workunit_id: String,
    pub claim_revision_id: Option<String>,
    pub protocol_id: String,
    pub worker_id: String,
    pub worker_profile: WorkerProfile,
    pub runtime_class: String,
    pub runtime_digest: String,
    pub created_at: String,
    pub expires_at: Option<String>,
    pub parser_version: String,
    pub status: RunStatus,
    pub invalid_reasons: Vec<InvalidReason>,
    pub failure_diagnostics: Option<FailureDiagnostics>,
    pub upf_metadata: Vec<UpfHeaderMeta>,
    pub observables: Option<QeObservables>,
    pub artifacts: Vec<ArtifactDescriptor>,
    pub signature: Option<HybridSignature>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct PrimaryRef {
    pub workunit_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ControlRef {
    pub workunit_id: String,
    pub control_protocol_id: String,
    pub purpose: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ClaimWorkUnits {
    pub primary: BTreeMap<String, PrimaryRef>,
    pub controls: BTreeMap<String, ControlRef>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct AssertionSpec {
    pub id: String,
    pub ast: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ClaimSpec {
    pub schema_version: String,
    pub claim_id: String,
    pub claim_kind: String,
    pub title: String,
    pub protocol_id: String,
    pub workunits: ClaimWorkUnits,
    pub assertions: Vec<AssertionSpec>,
}

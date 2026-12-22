//! Core Calcum v0.4 data structures (`no_std + alloc`).

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::crypto::HybridSignature;
use crate::jcs::sha256_prefixed;

pub const MAX_SINGLE_ARTIFACT_BYTES: u64 = 16 * 1024 * 1024;
pub const MAX_AGGREGATE_OUT_BYTES: u64 = 32 * 1024 * 1024;
pub const EVIDENCE_FILE: &str = "evidence.json";

pub struct ArtifactSpec {
    pub filename: &'static str,
    pub role: &'static str,
    pub media_type: &'static str,
}

/// The complete SCF artifact set. The evidence envelope is never its own artifact.
pub const ARTIFACT_SPECS: &[ArtifactSpec] = &[
    ArtifactSpec {
        filename: "manifest.json",
        role: "manifest",
        media_type: "application/json",
    },
    ArtifactSpec {
        filename: "pw.in",
        role: "qe_input",
        media_type: "text/plain",
    },
    ArtifactSpec {
        filename: "pw.out",
        role: "qe_stdout",
        media_type: "text/plain",
    },
    ArtifactSpec {
        filename: "data-file-schema.xml",
        role: "qe_xml",
        media_type: "application/xml",
    },
];

pub fn artifact_spec(filename: &str) -> Option<&'static ArtifactSpec> {
    ARTIFACT_SPECS.iter().find(|s| s.filename == filename)
}

pub fn artifact_descriptor(filename: &str, bytes: &[u8]) -> Result<ArtifactDescriptor, String> {
    let spec = artifact_spec(filename).ok_or_else(|| format!("unexpected artifact: {filename}"))?;
    if bytes.len() as u64 > MAX_SINGLE_ARTIFACT_BYTES {
        return Err(format!("oversized artifact: {filename}"));
    }
    let sha256 = sha256_prefixed(bytes);
    Ok(ArtifactDescriptor {
        role: spec.role.into(),
        media_type: spec.media_type.into(),
        uri: format!("cas://{sha256}"),
        sha256,
        size_bytes: bytes.len() as u64,
    })
}

pub fn valid_sha256(s: &str) -> bool {
    s.strip_prefix("sha256:")
        .is_some_and(|h| h.len() == 64 && h.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')))
}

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
    /// Signed as null: a shared workunit may serve multiple claim revisions.
    pub claim_revision_id: Option<String>,
    pub protocol_id: String,
    pub worker_id: String,
    pub worker_profile: WorkerProfile,
    pub runtime_class: String,
    pub runtime_digest: String,
    pub created_at: String,
    /// Hub-issued RFC 3339 hard deadline, never the renewable heartbeat expiry.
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

impl QeObservables {
    pub(crate) fn validate(&self) -> Result<(), String> {
        let n = self.nat as usize;
        if n == 0
            || self.formula_units_per_cell == 0
            || !self.scf_converged
            || self.scf_iterations == 0
            || self.forces_ev_a.len() != n
            || self.site_magnetization_mu_b.len() != n
            || self.species_order.is_empty()
            || self.species_order.len() > n
        {
            return Err("invalid SCF counts, convergence flag or array lengths".into());
        }
        let scalars = [
            self.e_tot_ev,
            self.e_ev_per_atom,
            self.e_ev_per_fu,
            self.smearing_ts_ev,
            self.max_force_component_ev_a,
            self.pressure_kbar,
            self.total_magnetization_mu_b,
            self.absolute_magnetization_mu_b,
        ];
        if !scalars
            .iter()
            .chain(self.forces_ev_a.iter().flatten())
            .chain(self.stress_kbar.iter().flatten())
            .chain(self.site_magnetization_mu_b.values())
            .all(|v| v.is_finite())
        {
            return Err("non-finite SCF observable".into());
        }
        Ok(())
    }
}

/// Structural validation; the caller authenticates the signer and checks CAS bytes.
pub fn validate_evidence_bundle(ev: &EvidenceBundle) -> Result<(), String> {
    if ev.engine != "qe-pw" || ev.task != "scf" {
        return Err("unsupported evidence engine/task".into());
    }
    let assigned = ev.execution_mode == ExecutionMode::HubAssigned;
    if ev.claim_revision_id.is_some()
        || ev.assignment_id.is_some() != assigned
        || ev.expires_at.is_some() != assigned
    {
        return Err("invalid shared workunit lease fields".into());
    }
    if !valid_sha256(&ev.workunit_id)
        || !valid_sha256(&ev.protocol_id)
        || !valid_sha256(&ev.runtime_digest)
    {
        return Err("invalid evidence content digest".into());
    }
    let mut roles = BTreeSet::new();
    let mut total = 0;
    for a in &ev.artifacts {
        if !ARTIFACT_SPECS
            .iter()
            .any(|s| s.role == a.role && s.media_type == a.media_type)
            || !roles.insert(a.role.as_str())
            || !valid_sha256(&a.sha256)
            || (a.role == "manifest" && a.sha256 != ev.workunit_id)
            || a.size_bytes > MAX_SINGLE_ARTIFACT_BYTES
        {
            return Err(format!("invalid or duplicate artifact: {}", a.role));
        }
        total += a.size_bytes;
    }
    if total > MAX_AGGREGATE_OUT_BYTES || !roles.contains("manifest") {
        return Err("missing manifest or oversized artifact set".into());
    }
    if ev
        .upf_metadata
        .iter()
        .any(|m| !m.z_valence.is_finite() || m.z_valence <= 0.0 || !valid_sha256(&m.sha256))
    {
        return Err("invalid UPF metadata".into());
    }
    match (ev.status, &ev.observables, &ev.failure_diagnostics) {
        (RunStatus::Converged, Some(obs), None)
            if ev.invalid_reasons.is_empty() && roles.len() == ARTIFACT_SPECS.len() =>
        {
            obs.validate()
        }
        (RunStatus::Converged, _, _) => {
            Err("inconsistent converged evidence or missing artifacts".into())
        }
        (_, None, Some(diag)) if !ev.invalid_reasons.is_empty() => {
            if diag
                .stderr_tail_sha256
                .as_ref()
                .is_some_and(|s| !valid_sha256(s))
                || ev.invalid_reasons.iter().any(|r| {
                    r.code.is_empty()
                        || r.field.is_empty()
                        || r.threshold
                            .into_iter()
                            .chain(r.observed)
                            .any(|x| !x.is_finite())
                })
            {
                return Err("invalid failure diagnostics or reason".into());
            }
            Ok(())
        }
        _ => Err("inconsistent failure evidence".into()),
    }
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

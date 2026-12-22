//! Deterministic Section 8 drift comparator and arrival-order-independent quorum settlement (`no_std + alloc`).

use alloc::collections::BTreeSet;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use libm::fabs;
use serde::{Deserialize, Serialize};

pub use crate::types::validate_evidence_bundle;
use crate::types::{EvidenceBundle, InvalidReason, QeObservables, RunStatus, WorkerProfile};
pub use compare_scf_pair as compare_pair;

// Default CPU-stack drift tolerances for qe-pw scf (SPEC.md Section 8)
pub const TOL_E_EV_PER_ATOM: f64 = 1.0e-4;
pub const TOL_FORCE_EV_A: f64 = 0.01;
pub const TOL_STRESS_KBAR: f64 = 0.5;
pub const TOL_MAG_MU_B: f64 = 0.05;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct FieldDiff {
    pub field: String,
    pub max_delta: f64,
    pub tolerance: f64,
    pub passed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PairComparison {
    pub left_id: String,
    pub right_id: String,
    pub passed: bool,
    pub failure_reason: Option<String>,
    pub field_diffs: Vec<FieldDiff>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum QuorumVerdict {
    ReplicatedAlpha,
    TieBreakNeeded,
    NeedsDiagnosis,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct QuorumSettlement {
    pub verdict: QuorumVerdict,
    pub quorum_ids: Vec<String>,
    pub pair_comparisons: Vec<PairComparison>,
    pub note: String,
}

fn reason_signature_set(reasons: &[InvalidReason]) -> BTreeSet<(String, String, Option<u64>)> {
    reasons
        .iter()
        .map(|r| {
            (
                r.code.clone(),
                r.field.clone(),
                r.threshold.map(f64::to_bits),
            )
        })
        .collect()
}

fn check_scalar(diffs: &mut Vec<FieldDiff>, field: &str, a: f64, b: f64, tol: f64) -> bool {
    let valid = a.is_finite() && b.is_finite();
    let delta = if valid { fabs(a - b) } else { f64::INFINITY };
    let passed = valid && delta.is_finite() && tol.is_finite() && delta <= tol;
    diffs.push(FieldDiff {
        field: field.to_string(),
        max_delta: delta,
        tolerance: tol,
        passed,
    });
    passed
}

fn compare_observables(
    a: &QeObservables,
    b: &QeObservables,
    diffs: &mut Vec<FieldDiff>,
) -> Result<bool, String> {
    if a.nat != b.nat
        || a.formula_units_per_cell != b.formula_units_per_cell
        || a.scf_converged != b.scf_converged
    {
        return Err(String::from(
            "nat, formula_units_per_cell, or scf_converged mismatch",
        ));
    }
    if a.species_order != b.species_order {
        return Err(String::from("species_order mismatch"));
    }
    if a.forces_ev_a.len() != a.nat as usize || b.forces_ev_a.len() != b.nat as usize {
        return Err(String::from("forces_ev_a length does not equal nat"));
    }

    let nat_f = a.nat as f64;
    let nfu_f = a.formula_units_per_cell as f64;
    let mut all_ok = true;

    all_ok &= check_scalar(
        diffs,
        "e_ev_per_atom",
        a.e_ev_per_atom,
        b.e_ev_per_atom,
        TOL_E_EV_PER_ATOM,
    );
    all_ok &= check_scalar(
        diffs,
        "e_tot_ev",
        a.e_tot_ev,
        b.e_tot_ev,
        TOL_E_EV_PER_ATOM * nat_f,
    );
    all_ok &= check_scalar(
        diffs,
        "smearing_ts_ev",
        a.smearing_ts_ev,
        b.smearing_ts_ev,
        TOL_E_EV_PER_ATOM * nat_f,
    );
    all_ok &= check_scalar(
        diffs,
        "e_ev_per_fu",
        a.e_ev_per_fu,
        b.e_ev_per_fu,
        TOL_E_EV_PER_ATOM * nat_f / nfu_f,
    );
    all_ok &= check_scalar(
        diffs,
        "max_force_component_ev_a",
        a.max_force_component_ev_a,
        b.max_force_component_ev_a,
        TOL_FORCE_EV_A,
    );

    let mut max_f_delta = 0.0_f64;
    for (fa, fb) in a.forces_ev_a.iter().zip(b.forces_ev_a.iter()) {
        for c in 0..3 {
            let d = if fa[c].is_finite() && fb[c].is_finite() {
                fabs(fa[c] - fb[c])
            } else {
                f64::INFINITY
            };
            if d > max_f_delta {
                max_f_delta = d;
            }
        }
    }
    let f_ok = max_f_delta.is_finite() && max_f_delta <= TOL_FORCE_EV_A;
    diffs.push(FieldDiff {
        field: "forces_ev_a".into(),
        max_delta: max_f_delta,
        tolerance: TOL_FORCE_EV_A,
        passed: f_ok,
    });
    all_ok &= f_ok;

    let mut max_s_delta = 0.0_f64;
    for r in 0..3 {
        for c in 0..3 {
            let va = a.stress_kbar[r][c];
            let vb = b.stress_kbar[r][c];
            let d = if va.is_finite() && vb.is_finite() {
                fabs(va - vb)
            } else {
                f64::INFINITY
            };
            if d > max_s_delta {
                max_s_delta = d;
            }
        }
    }
    let s_ok = max_s_delta.is_finite() && max_s_delta <= TOL_STRESS_KBAR;
    diffs.push(FieldDiff {
        field: "stress_kbar".into(),
        max_delta: max_s_delta,
        tolerance: TOL_STRESS_KBAR,
        passed: s_ok,
    });
    all_ok &= s_ok;

    all_ok &= check_scalar(
        diffs,
        "pressure_kbar",
        a.pressure_kbar,
        b.pressure_kbar,
        TOL_STRESS_KBAR,
    );
    all_ok &= check_scalar(
        diffs,
        "total_magnetization_mu_b",
        a.total_magnetization_mu_b,
        b.total_magnetization_mu_b,
        TOL_MAG_MU_B,
    );
    all_ok &= check_scalar(
        diffs,
        "absolute_magnetization_mu_b",
        a.absolute_magnetization_mu_b,
        b.absolute_magnetization_mu_b,
        TOL_MAG_MU_B,
    );

    if a.site_magnetization_mu_b.len() != b.site_magnetization_mu_b.len() {
        return Err(String::from("site_magnetization_mu_b key count mismatch"));
    }
    let mut max_site_m = 0.0_f64;
    for (site_id, &ma) in &a.site_magnetization_mu_b {
        let mb = *b
            .site_magnetization_mu_b
            .get(site_id)
            .ok_or_else(|| format!("missing site_magnetization_mu_b key {site_id}"))?;
        let d = if ma.is_finite() && mb.is_finite() {
            fabs(ma - mb)
        } else {
            f64::INFINITY
        };
        if d > max_site_m {
            max_site_m = d;
        }
    }
    let sm_ok = max_site_m.is_finite() && max_site_m <= TOL_MAG_MU_B;
    diffs.push(FieldDiff {
        field: "site_magnetization_mu_b".into(),
        max_delta: max_site_m,
        tolerance: TOL_MAG_MU_B,
        passed: sm_ok,
    });
    all_ok &= sm_ok;

    Ok(all_ok)
}

/// Compare two `qe-pw` `scf` evidence bundles under SPEC.md Section 8.
pub fn compare_scf_pair(
    left_id: &str,
    left: &EvidenceBundle,
    right_id: &str,
    right: &EvidenceBundle,
) -> PairComparison {
    let mut diffs = Vec::new();
    let error = validate_evidence_bundle(left)
        .and_then(|_| validate_evidence_bundle(right))
        .err();
    if error.is_some()
        || left.workunit_id != right.workunit_id
        || left.protocol_id != right.protocol_id
        || left_id == right_id
    {
        return PairComparison {
            left_id: left_id.into(),
            right_id: right_id.into(),
            passed: false,
            failure_reason: error.or_else(|| {
                Some(String::from(
                    "duplicate evidence or workunit/protocol mismatch",
                ))
            }),
            field_diffs: diffs,
        };
    }
    if left.status != right.status {
        return PairComparison {
            left_id: left_id.into(),
            right_id: right_id.into(),
            passed: false,
            failure_reason: Some(String::from("status mismatch")),
            field_diffs: diffs,
        };
    }
    if reason_signature_set(&left.invalid_reasons) != reason_signature_set(&right.invalid_reasons) {
        return PairComparison {
            left_id: left_id.into(),
            right_id: right_id.into(),
            passed: false,
            failure_reason: Some(String::from("invalid_reasons mismatch")),
            field_diffs: diffs,
        };
    }
    if left.status != RunStatus::Converged {
        return PairComparison {
            left_id: left_id.into(),
            right_id: right_id.into(),
            passed: true,
            failure_reason: None,
            field_diffs: diffs,
        };
    }
    match (&left.observables, &right.observables) {
        (Some(a), Some(b)) => match compare_observables(a, b, &mut diffs) {
            Ok(all_ok) => PairComparison {
                left_id: left_id.into(),
                right_id: right_id.into(),
                passed: all_ok,
                failure_reason: if all_ok {
                    None
                } else {
                    Some(String::from("observable drift exceeded tolerance"))
                },
                field_diffs: diffs,
            },
            Err(msg) => PairComparison {
                left_id: left_id.into(),
                right_id: right_id.into(),
                passed: false,
                failure_reason: Some(msg),
                field_diffs: diffs,
            },
        },
        _ => PairComparison {
            left_id: left_id.into(),
            right_id: right_id.into(),
            passed: false,
            failure_reason: Some(String::from("converged bundle missing observables")),
            field_diffs: diffs,
        },
    }
}

/// Arrival-order-independent quorum settlement over 2 or 3 `(evidence_id, bundle)` items.
pub fn settle_quorum(items: &[(String, EvidenceBundle)]) -> QuorumSettlement {
    let reject = |note: String| QuorumSettlement {
        verdict: QuorumVerdict::NeedsDiagnosis,
        quorum_ids: Vec::new(),
        pair_comparisons: Vec::new(),
        note,
    };
    if !(2..=3).contains(&items.len()) {
        return reject("expected two or three bundles".into());
    }
    let mut workers = BTreeSet::new();
    let mut ids = BTreeSet::new();
    for (id, ev) in items {
        if let Err(e) = validate_evidence_bundle(ev) {
            return reject(e);
        }
        if !workers.insert(&ev.worker_id)
            || !ids.insert(id)
            || id.is_empty()
            || ev.worker_id.is_empty()
            || ev.worker_profile == WorkerProfile::ChaosUnikernel
            || ev.workunit_id != items[0].1.workunit_id
            || ev.protocol_id != items[0].1.protocol_id
        {
            return reject("duplicate or ineligible vote, or mismatched job".into());
        }
    }
    let mut sorted: Vec<(&String, &EvidenceBundle)> = items.iter().map(|(id, b)| (id, b)).collect();
    sorted.sort_by(|a, b| a.0.cmp(b.0));

    let eligible = |ids: &[String]| {
        sorted
            .iter()
            .any(|(id, b)| ids.contains(id) && b.worker_profile == WorkerProfile::LinuxBwrap)
    };
    if !sorted
        .iter()
        .any(|(_, b)| b.worker_profile == WorkerProfile::LinuxBwrap)
    {
        return reject("SCF quorum requires linux_bwrap".into());
    }

    if sorted.len() == 2 {
        let cmp = compare_scf_pair(sorted[0].0, sorted[0].1, sorted[1].0, sorted[1].1);
        let passed = cmp.passed;
        return QuorumSettlement {
            verdict: if passed {
                QuorumVerdict::ReplicatedAlpha
            } else {
                QuorumVerdict::TieBreakNeeded
            },
            quorum_ids: if passed {
                alloc::vec![sorted[0].0.clone(), sorted[1].0.clone()]
            } else {
                Vec::new()
            },
            pair_comparisons: alloc::vec![cmp],
            note: if passed {
                String::from("2-of-2 match")
            } else {
                String::from("2-node mismatch; dispatch tie-breaker")
            },
        };
    }

    // 3-node tie-break (first 3 canonically sorted bundles)
    let ab = compare_scf_pair(sorted[0].0, sorted[0].1, sorted[1].0, sorted[1].1);
    let ac = compare_scf_pair(sorted[0].0, sorted[0].1, sorted[2].0, sorted[2].1);
    let bc = compare_scf_pair(sorted[1].0, sorted[1].1, sorted[2].0, sorted[2].1);
    let pass_count = (ab.passed as u8) + (ac.passed as u8) + (bc.passed as u8);

    let (verdict, quorum_ids, note) = match (pass_count, ab.passed, ac.passed, bc.passed) {
        (3, _, _, _) => (
            QuorumVerdict::ReplicatedAlpha,
            alloc::vec![
                sorted[0].0.clone(),
                sorted[1].0.clone(),
                sorted[2].0.clone()
            ],
            String::from("all-3 mutually match"),
        ),
        (1, true, false, false) => (
            QuorumVerdict::ReplicatedAlpha,
            alloc::vec![sorted[0].0.clone(), sorted[1].0.clone()],
            String::from("clean 2-of-3 match (A-B)"),
        ),
        (1, false, true, false) => (
            QuorumVerdict::ReplicatedAlpha,
            alloc::vec![sorted[0].0.clone(), sorted[2].0.clone()],
            String::from("clean 2-of-3 match (A-C)"),
        ),
        (1, false, false, true) => (
            QuorumVerdict::ReplicatedAlpha,
            alloc::vec![sorted[1].0.clone(), sorted[2].0.clone()],
            String::from("clean 2-of-3 match (B-C)"),
        ),
        (2, _, _, _) => (
            QuorumVerdict::NeedsDiagnosis,
            Vec::new(),
            String::from("non-transitive overlapping pairs routed to needs_diagnosis"),
        ),
        _ => (
            QuorumVerdict::NeedsDiagnosis,
            Vec::new(),
            String::from("all three bundles disagree"),
        ),
    };

    if verdict == QuorumVerdict::ReplicatedAlpha && !eligible(&quorum_ids) {
        return reject("winning pair must include linux_bwrap".into());
    }
    QuorumSettlement {
        verdict,
        quorum_ids,
        pair_comparisons: alloc::vec![ab, ac, bc],
        note,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{ExecutionMode, WorkerProfile};
    use alloc::collections::BTreeMap;

    fn make_bundle(e_per_atom: f64) -> EvidenceBundle {
        let mut site_m = BTreeMap::new();
        site_m.insert("Ni_1".into(), 1.6);
        site_m.insert("Ni_2".into(), -1.6);
        EvidenceBundle {
            schema_version: "0.4".into(),
            engine: "qe-pw".into(),
            task: "scf".into(),
            execution_mode: ExecutionMode::Local,
            assignment_id: None,
            workunit_id: crate::jcs::sha256_prefixed(b"sample"),
            claim_revision_id: None,
            protocol_id: crate::jcs::sha256_prefixed(b"protocol"),
            worker_id: format!("wk_{:032x}", e_per_atom.to_bits()),
            worker_profile: WorkerProfile::LinuxBwrap,
            runtime_class: "conda_qe72_x86_64".into(),
            runtime_digest: crate::jcs::sha256_prefixed(b"runtime"),
            created_at: "2026-12-20T22:00:00Z".into(),
            expires_at: None,
            parser_version: "calcum-qe-0.1.0".into(),
            status: RunStatus::Converged,
            invalid_reasons: Vec::new(),
            failure_diagnostics: None,
            upf_metadata: Vec::new(),
            observables: Some(QeObservables {
                nat: 2,
                formula_units_per_cell: 1,
                species_order: alloc::vec!["Ni1".into(), "Ni2".into()],
                scf_converged: true,
                scf_iterations: 20,
                e_tot_ev: e_per_atom * 2.0,
                e_ev_per_atom: e_per_atom,
                e_ev_per_fu: e_per_atom * 2.0,
                smearing_ts_ev: -0.001,
                max_force_component_ev_a: 0.0,
                forces_ev_a: alloc::vec![[0.0, 0.0, 0.0], [0.0, 0.0, 0.0]],
                stress_kbar: [[0.0; 3]; 3],
                pressure_kbar: 0.0,
                total_magnetization_mu_b: 0.0,
                absolute_magnetization_mu_b: 3.2,
                site_magnetization_mu_b: site_m,
            }),
            artifacts: crate::types::ARTIFACT_SPECS
                .iter()
                .map(|s| crate::types::artifact_descriptor(s.filename, b"sample").unwrap())
                .collect(),
            signature: None,
        }
    }

    #[test]
    fn invalid_bundles_or_ineligible_votes_cannot_win() {
        let a = make_bundle(-1.0);
        let mut b = make_bundle(-1.00001);
        let rejects = |b: &EvidenceBundle| assert!(!compare_pair("a", &a, "b", b).passed);
        b.observables.as_mut().unwrap().formula_units_per_cell = 0;
        rejects(&b);
        b.observables.as_mut().unwrap().formula_units_per_cell = 1;
        b.observables.as_mut().unwrap().scf_converged = false;
        rejects(&b);
        b.observables.as_mut().unwrap().scf_converged = true;
        b.artifacts.push(b.artifacts[0].clone());
        rejects(&b);
        b.artifacts.pop();
        b.worker_profile = WorkerProfile::ChaosUnikernel;
        assert_eq!(
            settle_quorum(&[("a".into(), a.clone()), ("b".into(), b)]).verdict,
            QuorumVerdict::NeedsDiagnosis
        );
        assert_eq!(
            settle_quorum(&[("a".into(), a.clone()), ("b".into(), a)]).verdict,
            QuorumVerdict::NeedsDiagnosis
        );
    }

    #[test]
    fn validates_digests_artifact_limits_and_all_measurements() {
        let valid = make_bundle(-1.0);
        assert!(validate_evidence_bundle(&valid).is_ok());
        let mut b = valid.clone();
        b.artifacts[0].sha256 = crate::jcs::sha256_prefixed(b"other");
        assert!(validate_evidence_bundle(&b).is_err());
        b = valid.clone();
        b.artifacts[1].size_bytes = crate::types::MAX_SINGLE_ARTIFACT_BYTES + 1;
        assert!(validate_evidence_bundle(&b).is_err());
        b = valid.clone();
        b.artifacts[1].sha256 = "sha256:bad".into();
        assert!(validate_evidence_bundle(&b).is_err());
        b = valid.clone();
        b.observables.as_mut().unwrap().stress_kbar[1][2] = f64::NAN;
        assert!(validate_evidence_bundle(&b).is_err());
        b = valid.clone();
        b.observables.as_mut().unwrap().forces_ev_a[1][2] = f64::INFINITY;
        assert!(validate_evidence_bundle(&b).is_err());
        b = valid;
        b.status = RunStatus::FailedConvergence;
        assert!(validate_evidence_bundle(&b).is_err());
    }

    #[test]
    fn non_transitive_triple_routes_to_needs_diagnosis() {
        // A-B diff = 0.8e-4 (pass), B-C diff = 0.8e-4 (pass), A-C diff = 1.6e-4 (fail)!
        let items = alloc::vec![
            ("ev_a".into(), make_bundle(-100.00000)),
            ("ev_b".into(), make_bundle(-100.00008)),
            ("ev_c".into(), make_bundle(-100.00016)),
        ];
        let res = settle_quorum(&items);
        assert_eq!(res.verdict, QuorumVerdict::NeedsDiagnosis);
        assert!(res.quorum_ids.is_empty());
    }

    #[test]
    fn all_three_match_is_arrival_order_independent() {
        let items1 = alloc::vec![
            ("ev_c".into(), make_bundle(-100.00002)),
            ("ev_a".into(), make_bundle(-100.00000)),
            ("ev_b".into(), make_bundle(-100.00001)),
        ];
        let items2 = alloc::vec![
            ("ev_a".into(), make_bundle(-100.00000)),
            ("ev_b".into(), make_bundle(-100.00001)),
            ("ev_c".into(), make_bundle(-100.00002)),
        ];
        let r1 = settle_quorum(&items1);
        let r2 = settle_quorum(&items2);
        assert_eq!(r1.verdict, QuorumVerdict::ReplicatedAlpha);
        assert_eq!(r1.quorum_ids, alloc::vec!["ev_a", "ev_b", "ev_c"]);
        assert_eq!(r1, r2);
    }
}

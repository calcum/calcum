//! Closed typed JSON-array AST assertion evaluator with conservative tolerance propagation (`no_std + alloc`).

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use libm::fabs;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::compare::{TOL_E_EV_PER_ATOM, TOL_FORCE_EV_A, TOL_MAG_MU_B, TOL_STRESS_KBAR};
use crate::types::{ClaimSpec, EvidenceBundle, RunStatus, WorkUnitSpec};
mod selection;
pub type Quorums = BTreeMap<String, Vec<(String, EvidenceBundle)>>;
pub type Manifests = BTreeMap<String, WorkUnitSpec>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dim {
    EnergyPerAtom,
    EnergyPerFu,
    EnergyTotal,
    Force,
    Pressure,
    Mag,
    DimensionlessLiteral,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct TypedScalar {
    pub value: f64,
    pub tol: f64,
    pub dim: Dim,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum EvalError {
    InvalidAst(String),
    UnknownAlias(String),
    UnknownField(String),
    MissingObservables(String),
    DimensionMismatch(String),
    NonFiniteOrOverflow,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AssertionOutcome {
    Passed,
    Failed,
    BorderlineNeedsDiagnosis,
    Error(EvalError),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AssertionReport {
    pub id: String,
    pub outcome: AssertionOutcome,
    pub evaluated_evidence_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct EvaluationRecord {
    pub claim_id: String,
    pub overall_state: String,
    pub assertions: Vec<AssertionReport>,
}

fn lookup_field(
    alias: &str,
    field_path: &str,
    bundles: &BTreeMap<String, &EvidenceBundle>,
) -> Result<TypedScalar, EvalError> {
    let b = bundles
        .get(alias)
        .ok_or_else(|| EvalError::UnknownAlias(alias.to_string()))?;
    if b.status != RunStatus::Converged {
        return Err(EvalError::MissingObservables(format!(
            "{alias} status is not converged"
        )));
    }
    let obs = b
        .observables
        .as_ref()
        .ok_or_else(|| EvalError::MissingObservables(alias.to_string()))?;

    let nat_f = obs.nat as f64;
    let nfu_f = obs.formula_units_per_cell as f64;
    let (value, tol, dim) = match field_path {
        "e_ev_per_atom" => (obs.e_ev_per_atom, TOL_E_EV_PER_ATOM, Dim::EnergyPerAtom),
        "e_ev_per_fu" => (
            obs.e_ev_per_fu,
            TOL_E_EV_PER_ATOM * nat_f / nfu_f,
            Dim::EnergyPerFu,
        ),
        "e_tot_ev" => (obs.e_tot_ev, TOL_E_EV_PER_ATOM * nat_f, Dim::EnergyTotal),
        "smearing_ts_ev" => (
            obs.smearing_ts_ev,
            TOL_E_EV_PER_ATOM * nat_f,
            Dim::EnergyTotal,
        ),
        "max_force_component_ev_a" => (obs.max_force_component_ev_a, TOL_FORCE_EV_A, Dim::Force),
        "pressure_kbar" => (obs.pressure_kbar, TOL_STRESS_KBAR, Dim::Pressure),
        "total_magnetization_mu_b" => (obs.total_magnetization_mu_b, TOL_MAG_MU_B, Dim::Mag),
        "absolute_magnetization_mu_b" => (obs.absolute_magnetization_mu_b, TOL_MAG_MU_B, Dim::Mag),
        other => {
            if let Some(site_id) = other.strip_prefix("site_magnetization_mu_b.") {
                let m = *obs
                    .site_magnetization_mu_b
                    .get(site_id)
                    .ok_or_else(|| EvalError::UnknownField(field_path.to_string()))?;
                (m, TOL_MAG_MU_B, Dim::Mag)
            } else {
                return Err(EvalError::UnknownField(field_path.to_string()));
            }
        }
    };
    if !value.is_finite() || !tol.is_finite() {
        return Err(EvalError::NonFiniteOrOverflow);
    }
    Ok(TypedScalar { value, tol, dim })
}

fn unify_dim(a: Dim, b: Dim) -> Result<Dim, EvalError> {
    if a == b {
        Ok(a)
    } else if a == Dim::DimensionlessLiteral {
        Ok(b)
    } else if b == Dim::DimensionlessLiteral {
        Ok(a)
    } else {
        Err(EvalError::DimensionMismatch(format!("{a:?} vs {b:?}")))
    }
}

fn eval_scalar(
    node: &Value,
    bundles: &BTreeMap<String, &EvidenceBundle>,
) -> Result<TypedScalar, EvalError> {
    match node {
        Value::Number(n) => {
            let v = n.as_f64().ok_or(EvalError::NonFiniteOrOverflow)?;
            if !v.is_finite() {
                return Err(EvalError::NonFiniteOrOverflow);
            }
            Ok(TypedScalar {
                value: v,
                tol: 0.0,
                dim: Dim::DimensionlessLiteral,
            })
        }
        Value::String(path) => {
            let (alias, field) = path.split_once('.').ok_or_else(|| {
                EvalError::InvalidAst(format!("expected alias.field, got {path}"))
            })?;
            lookup_field(alias, field, bundles)
        }
        Value::Array(arr) if !arr.is_empty() => {
            let op = arr[0]
                .as_str()
                .ok_or_else(|| EvalError::InvalidAst(String::from("operator must be string")))?;
            match op {
                "-" => {
                    if arr.len() != 3 {
                        return Err(EvalError::InvalidAst(String::from("'-' takes 2 args")));
                    }
                    let (l, r) = (eval_scalar(&arr[1], bundles), eval_scalar(&arr[2], bundles));
                    let (l, r) = (l?, r?);
                    let dim = unify_dim(l.dim, r.dim)?;
                    let val = l.value - r.value;
                    let tol = l.tol + r.tol;
                    if !val.is_finite() || !tol.is_finite() {
                        return Err(EvalError::NonFiniteOrOverflow);
                    }
                    Ok(TypedScalar {
                        value: val,
                        tol,
                        dim,
                    })
                }
                "abs" => {
                    if arr.len() != 2 {
                        return Err(EvalError::InvalidAst(String::from("'abs' takes 1 arg")));
                    }
                    let x = eval_scalar(&arr[1], bundles)?;
                    Ok(TypedScalar {
                        value: fabs(x.value),
                        tol: x.tol,
                        dim: x.dim,
                    })
                }
                other => Err(EvalError::InvalidAst(format!(
                    "unsupported scalar op: {other}"
                ))),
            }
        }
        _ => Err(EvalError::InvalidAst(String::from(
            "invalid scalar AST node",
        ))),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TriBool {
    True,
    False,
    Borderline,
}

fn eval_bool(
    node: &Value,
    bundles: &BTreeMap<String, &EvidenceBundle>,
) -> Result<TriBool, EvalError> {
    let arr = node
        .as_array()
        .ok_or_else(|| EvalError::InvalidAst(String::from("boolean node must be array")))?;
    if arr.is_empty() {
        return Err(EvalError::InvalidAst(String::from("empty AST array")));
    }
    let op = arr[0]
        .as_str()
        .ok_or_else(|| EvalError::InvalidAst(String::from("operator must be string")))?;

    match op {
        "and" | "or" => {
            if arr.len() < 2 {
                return Err(EvalError::InvalidAst(format!("'{op}' needs >= 1 operand")));
            }
            let (mut value, decisive) = if op == "and" {
                (TriBool::True, TriBool::False)
            } else {
                (TriBool::False, TriBool::True)
            };
            let mut error = None;
            for item in &arr[1..] {
                match eval_bool(item, bundles) {
                    Err(e) if error.is_none() => error = Some(e),
                    Ok(v) if v == decisive || (value != decisive && v == TriBool::Borderline) => {
                        value = v
                    }
                    _ => {}
                }
            }
            error.map_or(Ok(value), Err)
        }
        "<" | "<=" | ">" | ">=" => {
            if arr.len() != 3 {
                return Err(EvalError::InvalidAst(format!("'{op}' takes 2 operands")));
            }
            let (l, r) = (eval_scalar(&arr[1], bundles), eval_scalar(&arr[2], bundles));
            let (l, r) = (l?, r?);
            unify_dim(l.dim, r.dim)?;
            let margin = l.tol + r.tol;
            let diff = l.value - r.value;
            if !diff.is_finite() || !margin.is_finite() {
                return Err(EvalError::NonFiniteOrOverflow);
            }
            let verdict = match op {
                "<" | "<=" => {
                    if diff < -margin {
                        TriBool::True
                    } else if diff > margin {
                        TriBool::False
                    } else {
                        TriBool::Borderline
                    }
                }
                ">" | ">=" => {
                    if diff > margin {
                        TriBool::True
                    } else if diff < -margin {
                        TriBool::False
                    } else {
                        TriBool::Borderline
                    }
                }
                _ => unreachable!(),
            };
            Ok(verdict)
        }
        other => Err(EvalError::InvalidAst(format!(
            "unsupported boolean op: {other}"
        ))),
    }
}

/// Evaluate all assertions in `claim` conservatively across every replicated evidence set.
///
/// `quorum_by_alias` maps each alias to all `(evidence_id, bundle)` members in its quorum set.
/// Every member must satisfy the assertion with margin exceeding combined drift tolerance.
pub fn evaluate_claim(
    claim: &ClaimSpec,
    quorum_by_alias: &BTreeMap<String, Vec<(String, EvidenceBundle)>>,
) -> EvaluationRecord {
    evaluate_claim_with_manifests(claim, quorum_by_alias, None)
}

/// Manifests, when available, are keyed by verified workunit content ID.
pub fn evaluate_claim_with_manifests(
    claim: &ClaimSpec,
    quorum_by_alias: &Quorums,
    manifests: Option<&Manifests>,
) -> EvaluationRecord {
    let mut reports = Vec::new();
    let mut any_failed = false;
    let mut any_diag = false;

    let groups = match selection::bind(claim, quorum_by_alias, manifests) {
        Ok(groups) => groups,
        Err(e) => {
            return EvaluationRecord {
                claim_id: claim.claim_id.clone(),
                overall_state: String::from("needs_diagnosis"),
                assertions: alloc::vec![AssertionReport {
                    id: String::from("_claim"),
                    outcome: AssertionOutcome::Error(e),
                    evaluated_evidence_ids: Vec::new(),
                }],
            };
        }
    };

    for assertion in &claim.assertions {
        let mut ids = Vec::new();
        let worst = selection::evaluate(
            &assertion.ast,
            quorum_by_alias,
            &groups,
            manifests,
            &mut ids,
        )
        .unwrap_or_else(AssertionOutcome::Error);
        match &worst {
            AssertionOutcome::Failed => any_failed = true,
            AssertionOutcome::BorderlineNeedsDiagnosis | AssertionOutcome::Error(_) => {
                any_diag = true
            }
            AssertionOutcome::Passed => {}
        }
        reports.push(AssertionReport {
            id: assertion.id.clone(),
            outcome: worst,
            evaluated_evidence_ids: ids,
        });
    }

    let overall_state = if any_diag {
        String::from("needs_diagnosis")
    } else if any_failed {
        String::from("failed_assertions")
    } else {
        String::from("replicated_alpha")
    };

    EvaluationRecord {
        claim_id: claim.claim_id.clone(),
        overall_state,
        assertions: reports,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::jcs::sha256_prefixed;
    use crate::types::{
        AssertionSpec, ClaimWorkUnits, ExecutionMode, PrimaryRef, QeObservables, WorkerProfile,
    };
    use serde_json::json;

    fn bundle_with_energy(manifest: &[u8], e_fu: f64, m1: f64, m2: f64) -> EvidenceBundle {
        let mut sm = BTreeMap::new();
        sm.insert("Ni_1".into(), m1);
        sm.insert("Ni_2".into(), m2);
        for i in 3..=12 {
            sm.insert(format!("site{i}"), 0.0);
        }
        EvidenceBundle {
            schema_version: "0.4".into(),
            engine: "qe-pw".into(),
            task: "scf".into(),
            execution_mode: ExecutionMode::Local,
            assignment_id: None,
            workunit_id: sha256_prefixed(manifest),
            claim_revision_id: None,
            protocol_id: sha256_prefixed(b"protocol"),
            worker_id: "wk_00000000000000000000000000000000".into(),
            worker_profile: WorkerProfile::LinuxBwrap,
            runtime_class: "conda_qe72_x86_64".into(),
            runtime_digest: sha256_prefixed(b"runtime"),
            created_at: "2026-12-20T22:00:00Z".into(),
            expires_at: None,
            parser_version: "calcum-qe-0.1.0".into(),
            status: RunStatus::Converged,
            invalid_reasons: Vec::new(),
            failure_diagnostics: None,
            upf_metadata: Vec::new(),
            observables: Some(QeObservables {
                nat: 12,
                formula_units_per_cell: 1,
                species_order: alloc::vec!["Ni1".into(), "Ni2".into()],
                scf_converged: true,
                scf_iterations: 20,
                e_tot_ev: e_fu,
                e_ev_per_atom: e_fu / 12.0,
                e_ev_per_fu: e_fu,
                smearing_ts_ev: -0.001,
                max_force_component_ev_a: 0.01,
                forces_ev_a: alloc::vec![[0.0, 0.0, 0.0]; 12],
                stress_kbar: [[0.0; 3]; 3],
                pressure_kbar: 0.0,
                total_magnetization_mu_b: m1 + m2,
                absolute_magnetization_mu_b: fabs(m1) + fabs(m2),
                site_magnetization_mu_b: sm,
            }),
            artifacts: crate::types::ARTIFACT_SPECS
                .iter()
                .map(|s| crate::types::artifact_descriptor(s.filename, manifest).unwrap())
                .collect(),
            signature: None,
        }
    }

    #[test]
    fn cartesian_margins_alias_coupling_and_errors() {
        let mut claim: ClaimSpec = serde_json::from_value(json!({
            "schema_version":"0.4","claim_id":"test","claim_kind":"original_claim","title":"test",
            "protocol_id":sha256_prefixed(b"protocol"),
            "workunits":{"primary":{
                "A":{"workunit_id":sha256_prefixed(b"a")},
                "B":{"workunit_id":sha256_prefixed(b"b")},
                "C":{"workunit_id":sha256_prefixed(b"a")}
            },"controls":{}},
            "assertions":[
                {"id":"product","ast":["<","A.e_ev_per_atom","B.e_ev_per_atom"]},
                {"id":"coupled","ast":["<",["abs",["-","A.e_ev_per_atom","C.e_ev_per_atom"]],0.00021]},
                {"id":"hidden","ast":["or",["<",0,1],["<","A.unknown",0]]}
            ]
        }))
        .unwrap();
        let mut q = Quorums::new();
        for (alias, wid, values) in [
            ("A", "a", [-1., -0.99992]),
            ("B", "b", [-0.99976, -0.99968]),
            ("C", "a", [-1., -0.99992]),
        ] {
            let members = values
                .into_iter()
                .enumerate()
                .map(|(i, e)| {
                    let b = bundle_with_energy(wid.as_bytes(), e * 12., 0., 0.);
                    (format!("{wid}{i}"), b)
                })
                .collect();
            q.insert(alias.into(), members);
        }
        let r = evaluate_claim(&claim, &q);
        assert_eq!(
            r.assertions[0].outcome,
            AssertionOutcome::BorderlineNeedsDiagnosis
        );
        assert_eq!(r.assertions[1].outcome, AssertionOutcome::Passed);
        assert_eq!(r.assertions[1].evaluated_evidence_ids, ["a0", "a1"]);
        assert!(matches!(
            r.assertions[2].outcome,
            AssertionOutcome::Error(EvalError::UnknownField(_))
        ));
        q.get_mut("B").unwrap().reverse();
        q.get_mut("C").unwrap().reverse();
        assert_eq!(r, evaluate_claim(&claim, &q));
        let mut wu: WorkUnitSpec =
            serde_json::from_str(include_str!("../tests/data/workunit.json")).unwrap();
        wu.protocol_id.clone_from(&claim.protocol_id);
        let incompatible = |other: WorkUnitSpec| {
            let manifests = Manifests::from([
                (sha256_prefixed(b"a"), wu.clone()),
                (sha256_prefixed(b"b"), other),
            ]);
            let r = evaluate_claim_with_manifests(&claim, &q, Some(&manifests));
            assert!(matches!(
                r.assertions[0].outcome,
                AssertionOutcome::Error(EvalError::DimensionMismatch(_))
            ));
        };
        let mut other = wu.clone();
        other.parameters.kshift = [1, 0, 0];
        incompatible(other);
        let mut other = wu.clone();
        other.parameters.kgrid = [4, 4, 4];
        incompatible(other);
        let mut other = wu.clone();
        other.structure.formula_canonical = "NiO2".into();
        incompatible(other);
        let mut terms = alloc::vec![json!("and")];
        for i in 0..13 {
            let alias = format!("X{i}");
            terms.push(json!(["<", format!("{alias}.e_ev_per_atom"), 0]));
            claim.workunits.primary.insert(
                alias.clone(),
                PrimaryRef {
                    workunit_id: sha256_prefixed(alias.as_bytes()),
                },
            );
            let mut list = q["A"].clone();
            for (_, ev) in &mut list {
                ev.workunit_id = sha256_prefixed(alias.as_bytes());
                ev.artifacts[0] =
                    crate::types::artifact_descriptor("manifest.json", alias.as_bytes()).unwrap();
            }
            q.insert(alias, list);
        }
        claim.assertions.truncate(1);
        claim.assertions[0].ast = Value::Array(terms);
        let r = evaluate_claim(&claim, &q);
        assert_eq!(r.overall_state, "needs_diagnosis");
        assert!(matches!(
            r.assertions[0].outcome,
            AssertionOutcome::Error(EvalError::InvalidAst(_))
        ));
    }

    #[test]
    fn ast_passes_clear_margin_and_catches_borderline_and_dim_mismatch() {
        let mut primary = BTreeMap::new();
        primary.insert(
            "outer_f2".into(),
            PrimaryRef {
                workunit_id: sha256_prefixed(b"a"),
            },
        );
        primary.insert(
            "inner_f_swap".into(),
            PrimaryRef {
                workunit_id: sha256_prefixed(b"b"),
            },
        );

        let claim = ClaimSpec {
            schema_version: "0.4".into(),
            claim_id: "clm-2026-0001".into(),
            claim_kind: "original_claim".into(),
            title: "Test".into(),
            protocol_id: sha256_prefixed(b"protocol"),
            workunits: ClaimWorkUnits {
                primary,
                controls: BTreeMap::new(),
            },
            assertions: alloc::vec![
                AssertionSpec {
                    id: "clear_pass".into(),
                    ast: json!([
                        ">",
                        ["-", "inner_f_swap.e_ev_per_fu", "outer_f2.e_ev_per_fu"],
                        1.5
                    ]),
                },
                AssertionSpec {
                    id: "borderline".into(),
                    // Exact difference is 2.216427; threshold within 0.001 < combined margin 0.0024
                    ast: json!([
                        ">",
                        ["-", "inner_f_swap.e_ev_per_fu", "outer_f2.e_ev_per_fu"],
                        2.2160
                    ]),
                },
                AssertionSpec {
                    id: "bad_dim".into(),
                    ast: json!([
                        ">",
                        ["-", "inner_f_swap.e_ev_per_fu", "outer_f2.pressure_kbar"],
                        0.0
                    ]),
                },
            ],
        };

        let mut q = BTreeMap::new();
        q.insert(
            "outer_f2".into(),
            alloc::vec![(
                "ev1".into(),
                bundle_with_energy(b"a", -27618.293916, 1.59, -1.59)
            )],
        );
        q.insert(
            "inner_f_swap".into(),
            alloc::vec![(
                "ev2".into(),
                bundle_with_energy(b"b", -27616.077489, 1.59, -1.59)
            )],
        );

        let rec = evaluate_claim(&claim, &q);
        assert_eq!(rec.overall_state, "needs_diagnosis");
        assert_eq!(rec.assertions[0].outcome, AssertionOutcome::Passed);
        assert_eq!(
            rec.assertions[1].outcome,
            AssertionOutcome::BorderlineNeedsDiagnosis
        );
        assert!(matches!(
            rec.assertions[2].outcome,
            AssertionOutcome::Error(EvalError::DimensionMismatch(_))
        ));
    }
}

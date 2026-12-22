use super::*;
use crate::qe_pw::parse_formula;
use crate::types::validate_evidence_bundle;
use alloc::collections::BTreeSet;

// Keep one dimension per physical workunit. Its aliases must describe the
// same accepted content IDs, even if they arrived in different orders.
type Members<'a> = Vec<&'a (String, EvidenceBundle)>;

pub(super) fn bind<'a>(
    claim: &ClaimSpec,
    sets: &'a Quorums,
    manifests: Option<&Manifests>,
) -> Result<BTreeMap<&'a str, Members<'a>>, EvalError> {
    let primary = &claim.workunits.primary;
    let controls = &claim.workunits.controls;
    if claim.assertions.is_empty()
        || sets.is_empty()
        || sets.len() != primary.len() + controls.len()
        || primary.keys().any(|k| controls.contains_key(k))
    {
        return Err(EvalError::InvalidAst(
            "empty assertions or invalid claim alias set".into(),
        ));
    }
    let mut groups = BTreeMap::new();
    for (alias, list) in sets {
        let (wid, pid) = primary
            .get(alias)
            .map(|p| (&p.workunit_id, &claim.protocol_id))
            .or_else(|| {
                controls
                    .get(alias)
                    .map(|c| (&c.workunit_id, &c.control_protocol_id))
            })
            .ok_or_else(|| EvalError::UnknownAlias(alias.clone()))?;
        let invalid = || EvalError::MissingObservables(format!("invalid quorum for {alias}"));
        if list.is_empty()
            || list.iter().any(|(_, b)| {
                &b.workunit_id != wid
                    || &b.protocol_id != pid
                    || validate_evidence_bundle(b).is_err()
            })
        {
            return Err(invalid());
        }
        if let Some(ms) = manifests {
            if ms.get(wid).is_none_or(|m| &m.protocol_id != pid) {
                return Err(invalid());
            }
        }
        let mut members: Members<'a> = list.iter().collect();
        members.sort_by_key(|m| &m.0);
        if let Some(prev) = groups.insert(list[0].1.workunit_id.as_str(), members) {
            if prev != groups[wid.as_str()] {
                return Err(invalid());
            }
        }
    }
    Ok(groups)
}

// Compare energy leaves of one numerical relation, not unrelated branches
// of an `and`/`or` (a control may legitimately use a different protocol).
fn references<'a>(
    node: &'a Value,
    aliases: &mut BTreeSet<&'a str>,
    sets: &Quorums,
    manifests: Option<&Manifests>,
    energy: &mut Option<&'a str>,
) -> Result<(), EvalError> {
    match node {
        Value::Array(a) => {
            let logical = matches!(a.first().and_then(Value::as_str), Some("and" | "or"));
            for arg in a.iter().skip(1) {
                if logical {
                    *energy = None;
                }
                references(arg, aliases, sets, manifests, energy)?;
            }
        }
        Value::String(s) => {
            let (alias, field) = s
                .split_once('.')
                .ok_or_else(|| EvalError::InvalidAst(s.clone()))?;
            let ev = &sets
                .get(alias)
                .ok_or_else(|| EvalError::UnknownAlias(alias.into()))?[0]
                .1;
            aliases.insert(alias);
            if matches!(
                field,
                "e_ev_per_atom" | "e_ev_per_fu" | "e_tot_ev" | "smearing_ts_ev"
            ) {
                let other = &sets[*energy.get_or_insert(alias)][0].1;
                let mismatch =
                    || EvalError::DimensionMismatch("incompatible energy operands".into());
                if other.protocol_id != ev.protocol_id {
                    return Err(mismatch());
                }
                if let Some(ms) = manifests {
                    let a = &ms[&other.workunit_id];
                    let b = &ms[&ev.workunit_id];
                    if a.parameters.kgrid != b.parameters.kgrid
                        || a.parameters.kshift != b.parameters.kshift
                        || (matches!(field, "e_tot_ev" | "smearing_ts_ev")
                            && a.structure.formula_units_per_cell
                                != b.structure.formula_units_per_cell)
                        || parse_formula(&a.structure.formula_canonical).map_err(|_| mismatch())?
                            != parse_formula(&b.structure.formula_canonical)
                                .map_err(|_| mismatch())?
                    {
                        return Err(mismatch());
                    }
                }
            }
        }
        _ => {}
    }
    Ok(())
}

pub(super) fn evaluate(
    ast: &Value,
    sets: &Quorums,
    groups: &BTreeMap<&str, Members<'_>>,
    manifests: Option<&Manifests>,
    ids: &mut Vec<String>,
) -> Result<AssertionOutcome, EvalError> {
    let mut aliases = BTreeSet::new();
    references(ast, &mut aliases, sets, manifests, &mut None)?;
    let mut dimensions = BTreeMap::new();
    for alias in aliases {
        let wid = sets[alias][0].1.workunit_id.as_str();
        dimensions.entry(wid).or_insert_with(Vec::new).push(alias);
    }
    let count = dimensions
        .keys()
        .try_fold(1usize, |n, wid| {
            n.checked_mul(groups[wid].len()).filter(|&n| n <= 4096)
        })
        .ok_or_else(|| EvalError::InvalidAst("combination budget exceeded".into()))?;
    for wid in dimensions.keys() {
        ids.extend(groups[wid].iter().map(|m| m.0.clone()));
    }
    ids.sort();
    ids.dedup();
    let mut result = Ok(AssertionOutcome::Passed);
    for mut index in 0..count {
        let mut snapshot = BTreeMap::new();
        for (wid, names) in &dimensions {
            let members = &groups[wid];
            let ev = &members[index % members.len()].1;
            index /= members.len();
            for alias in names {
                snapshot.insert(String::from(*alias), ev);
            }
        }
        // Visit every snapshot; deterministic first error outranks all votes.
        match eval_bool(ast, &snapshot) {
            Err(e) if result.is_ok() => result = Err(e),
            Ok(TriBool::Borderline) if result.is_ok() => {
                result = Ok(AssertionOutcome::BorderlineNeedsDiagnosis)
            }
            Ok(TriBool::False) if result == Ok(AssertionOutcome::Passed) => {
                result = Ok(AssertionOutcome::Failed)
            }
            _ => {}
        }
    }
    result
}

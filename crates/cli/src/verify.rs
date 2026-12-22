//! The local trust list, not the submitter, assigns operators and profiles.
use crate::cas;
use calcum_core::ast::{Manifests, Quorums, evaluate_claim_with_manifests};
use calcum_core::compare::{QuorumSettlement, QuorumVerdict, settle_quorum};
use calcum_core::crypto::HybridPublicKey;
use calcum_core::jcs::{sha256_jcs, to_jcs_bytes, unsigned_evidence_jcs};
use calcum_core::qe_pw::validate_workunit;
use calcum_core::types::*;
use calcum_entry::{parse_json, read_json};
use serde::Deserialize;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

#[derive(clap::Args)]
pub struct Trust {
    /// Trusted JSON array of operator_id, worker_profile and public_key records.
    #[arg(long)]
    worker_keys: PathBuf,
    /// Verify every referenced object and resolve workunit manifests.
    #[arg(long)]
    cas_dir: Option<PathBuf>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Worker {
    operator_id: String,
    worker_profile: WorkerProfile,
    public_key: HybridPublicKey,
    worker_id: Option<String>,
}
struct Verifier {
    keys: BTreeMap<String, Worker>,
    root: Option<PathBuf>,
    manifests: Manifests,
}
impl Verifier {
    fn new(trust: Trust) -> Result<Self, String> {
        let workers: Vec<Worker> = read_json(&trust.worker_keys)?;
        let mut keys = BTreeMap::new();
        for w in workers {
            let id = w
                .public_key
                .worker_id()
                .map_err(|e| format!("worker ID: {e:?}"))?;
            if w.operator_id.trim().is_empty()
                || w.operator_id != w.operator_id.trim()
                || w.worker_id.as_ref().is_some_and(|s| s != &id)
                || keys.insert(id, w).is_some()
            {
                return Err("invalid or duplicate trusted worker".into());
            }
        }
        Ok(Self {
            keys,
            root: trust.cas_dir,
            manifests: Manifests::new(),
        })
    }

    fn authenticate(&mut self, path: &Path) -> Result<(String, EvidenceBundle), String> {
        let raw: Value = read_json(path)?;
        let ev: EvidenceBundle = serde_json::from_value(raw.clone()).map_err(|e| e.to_string())?;
        validate_evidence_bundle(&ev)?;
        let w = self.keys.get(&ev.worker_id).ok_or("untrusted worker")?;
        if ev.worker_profile != w.worker_profile
            || ev.worker_profile == WorkerProfile::ChaosUnikernel
        {
            return Err("ineligible worker profile".into());
        }
        let signature = ev.signature.as_ref().ok_or("unsigned evidence")?;
        let payload = unsigned_evidence_jcs(&ev).map_err(|e| e.to_string())?;
        w.public_key
            .verify(&payload, signature)
            .map_err(|e| format!("invalid hybrid signature: {e:?}"))?;
        let id = sha256_jcs(&raw).map_err(|e| e.to_string())?;
        if id != sha256_jcs(&ev).map_err(|e| e.to_string())? {
            return Err("evidence wire fields differ from signed schema".into());
        }
        crate::sandbox::validate_lease(
            ev.execution_mode,
            ev.assignment_id.as_deref(),
            ev.expires_at.as_deref(),
        )?;
        for a in &ev.artifacts {
            if let Some(root) = &self.root {
                let bytes = cas::get(root, &a.sha256, a.size_bytes)?;
                if a.role == "manifest" {
                    let value: Value = parse_json(&bytes)?;
                    if to_jcs_bytes(&value).map_err(|e| e.to_string())? != bytes {
                        return Err("non-canonical manifest".into());
                    }
                    let wu: WorkUnitSpec =
                        serde_json::from_value(value).map_err(|e| e.to_string())?;
                    validate_workunit(&wu).map_err(|e| format!("manifest: {e:?}"))?;
                    if wu.protocol_id != ev.protocol_id
                        || ev.observables.as_ref().is_some_and(|o| {
                            o.nat as usize != wu.structure.sites.len()
                                || o.formula_units_per_cell != wu.structure.formula_units_per_cell
                                || o.species_order.iter().ne(wu
                                    .structure
                                    .species
                                    .iter()
                                    .map(|s| &s.species))
                                || wu
                                    .structure
                                    .sites
                                    .iter()
                                    .any(|s| !o.site_magnetization_mu_b.contains_key(&s.site_id))
                        })
                    {
                        return Err("evidence/manifest mismatch".into());
                    }
                    self.manifests.insert(ev.workunit_id.clone(), wu);
                }
            }
        }
        Ok((id, ev))
    }

    fn settle(&self, items: &[(String, EvidenceBundle)]) -> Result<QuorumSettlement, String> {
        let mut operators = BTreeSet::new();
        if !(2..=3).contains(&items.len())
            || items
                .iter()
                .any(|(_, b)| !operators.insert(&self.keys[&b.worker_id].operator_id))
        {
            return Err("need 2-3 independent operators per workunit".into());
        }
        Ok(settle_quorum(items))
    }
}

pub fn compare(trust: Trust, files: Vec<PathBuf>) -> Result<(), String> {
    if !(2..=3).contains(&files.len()) {
        return Err("compare requires two or three bundles".into());
    }
    let mut verifier = Verifier::new(trust)?;
    let items = files
        .iter()
        .map(|p| verifier.authenticate(p))
        .collect::<Result<Vec<_>, _>>()?;
    let result = verifier.settle(&items)?;
    println!(
        "{}",
        serde_json::to_string_pretty(&result).map_err(|e| e.to_string())?
    );
    if result.verdict != QuorumVerdict::ReplicatedAlpha {
        return Err(result.note);
    }
    Ok(())
}

pub fn verify(trust: Trust, path: &Path, pairs: Vec<String>) -> Result<(), String> {
    let mut verifier = Verifier::new(trust)?;
    let claim: ClaimSpec = read_json(path)?;
    if claim.assertions.is_empty() || claim.workunits.primary.is_empty() {
        return Err("claim needs primary workunits and assertions".into());
    }
    let mut declared = BTreeMap::new();
    for (name, r) in &claim.workunits.primary {
        declared.insert(name.as_str(), (&r.workunit_id, &claim.protocol_id));
    }
    for (name, r) in &claim.workunits.controls {
        if declared
            .insert(name.as_str(), (&r.workunit_id, &r.control_protocol_id))
            .is_some()
        {
            return Err("duplicate claim alias".into());
        }
    }
    // Settle once per physical workunit, even when it has multiple aliases.
    // A repeated reference is not another vote or a separate tie-break.
    let mut by_workunit = Quorums::new();
    let mut supplied = BTreeMap::<String, BTreeSet<String>>::new();
    for pair in pairs {
        let (alias, path) = pair.split_once('=').ok_or("expected alias=path.json")?;
        let &(wid, pid) = declared
            .get(alias)
            .ok_or_else(|| format!("undeclared alias: {alias}"))?;
        let (id, ev) = verifier.authenticate(Path::new(path))?;
        if &ev.workunit_id != wid || &ev.protocol_id != pid {
            return Err(format!("wrong workunit or protocol for {alias}"));
        }
        let alias_ids = supplied.entry(alias.to_owned()).or_default();
        if !alias_ids.insert(id.clone()) {
            return Err(format!("duplicate evidence for {alias}"));
        }
        let set = by_workunit.entry(wid.clone()).or_default();
        if !set.iter().any(|(seen, _)| seen == &id) {
            if set.len() == 3 {
                return Err("too many votes for workunit".into());
            }
            set.push((id, ev));
        }
    }
    for (wid, items) in &mut by_workunit {
        let settlement = verifier.settle(items)?;
        if settlement.verdict != QuorumVerdict::ReplicatedAlpha {
            return Err(format!("{wid}: {}", settlement.note));
        }
        items.retain(|(id, _)| settlement.quorum_ids.contains(id));
        if items
            .iter()
            .any(|(_, ev)| ev.status != RunStatus::Converged)
        {
            return Err(format!("{wid}: quorum did not converge"));
        }
    }
    let mut sets = Quorums::new();
    for (alias, (wid, _)) in declared {
        if !supplied.contains_key(alias) {
            return Err(format!("missing evidence for {alias}"));
        }
        sets.insert(alias.to_owned(), by_workunit[wid].clone());
    }
    let record = evaluate_claim_with_manifests(
        &claim,
        &sets,
        verifier.root.as_ref().map(|_| &verifier.manifests),
    );
    println!(
        "{}",
        String::from_utf8(to_jcs_bytes(&record).map_err(|e| e.to_string())?)
            .map_err(|e| e.to_string())?
    );
    if record.overall_state != "replicated_alpha" {
        return Err(format!(
            "claim verification state: {}",
            record.overall_state
        ));
    }
    Ok(())
}

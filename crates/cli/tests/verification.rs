//! Exercise the public CLI with independent deterministic test identities.
use calcum_core::crypto::HybridKeypair;
use calcum_core::jcs::{sha256_prefixed, to_jcs_bytes, unsigned_evidence_jcs};
use calcum_core::types::*;
use calcum_entry::{Job, result::envelope};
use serde_json::json;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::process::Command;

fn put(root: &Path, bytes: &[u8]) {
    let sha = sha256_prefixed(bytes);
    let h = &sha[7..];
    let dir = root.join("sha256").join(&h[..2]).join(&h[2..4]);
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join(h), bytes).unwrap();
}

#[test]
fn hub_run_requires_a_shared_lease_and_an_existing_key_before_runtime_setup() {
    let tmp = tempfile::tempdir().unwrap();
    let data = Path::new(env!("CARGO_MANIFEST_DIR")).join("../core/tests/data");
    let run = |lease: &[&str]| {
        let output = Command::new(env!("CARGO_BIN_EXE_calcum"))
            .current_dir(tmp.path())
            .args(["run", "--protocol"])
            .arg(data.join("protocol.json"))
            .arg("--workunit")
            .arg(data.join("workunit.json"))
            .args(["--upf-dir", ".", "--lock", "missing"])
            .args(["--key-file", "keys/local.key"])
            .args(["--execution-mode", "hub_assigned"])
            .args(lease)
            .output()
            .unwrap();
        assert!(!output.status.success());
        String::from_utf8(output.stderr).unwrap()
    };
    let mut lease = vec![
        "--assignment-id",
        "82291a15-4f90-4273-b6bd-64f0ccc52db0",
        "--expires-at",
        "2027-01-01T00:00:00.123400Z",
    ];
    assert!(run(&lease[..2]).contains("--expires-at"));
    assert!(run(&lease[2..]).contains("--assignment-id"));
    assert!(run(&lease).contains("signing key"));
    assert!(!tmp.path().join("keys").exists());
    let revision = sha256_prefixed(b"revision");
    lease.extend(["--claim-revision-id", &revision]);
    assert!(run(&lease).contains("unexpected argument '--claim-revision-id'"));
    lease.truncate(4);
    lease[3] = "2027-02-30T00:00:00Z";
    assert!(run(&lease).contains("invalid RFC3339"));
    lease[1] = "bad";
    assert!(run(&lease).contains("invalid assignment UUID"));
}

#[test]
fn signed_quorum_requires_distinct_trusted_operators_and_intact_cas() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let wu: WorkUnitSpec =
        serde_json::from_str(include_str!("../../core/tests/data/workunit.json")).unwrap();
    let manifest = to_jcs_bytes(&wu).unwrap();
    let job = Job {
        wu,
        wid: sha256_prefixed(&manifest),
        manifest,
        protocol: serde_json::from_str(include_str!("../../core/tests/data/protocol.json"))
            .unwrap(),
        protocol_bytes: vec![],
    };
    let claim = json!({"schema_version":"0.4","claim_id":"test","claim_kind":"original_claim","title":"test","protocol_id":job.wu.protocol_id,
        "workunits":{"primary":{"A":{"workunit_id":job.wid}},"controls":{}},"assertions":[{"id":"E","ast":["<","A.e_tot_ev",0]}]});
    fs::write(root.join("claim"), claim.to_string()).unwrap();
    let mut workers = vec![];
    for i in 1..=3 {
        let kp = HybridKeypair::from_seeds([i; 32], [i + 3; 32]);
        let pk = kp.public_key();
        workers.push(
            json!({"operator_id":format!("op{i}"),"worker_profile":"linux_bwrap","public_key":pk}),
        );
        let mut ev = envelope(
            &job,
            WorkerProfile::LinuxBwrap,
            "conda_qe72_x86_64".into(),
            sha256_prefixed(b"lock"),
            vec![],
        )
        .unwrap();
        ev.worker_id = pk.worker_id().unwrap();
        if i != 3 {
            ev.execution_mode = ExecutionMode::HubAssigned;
            ev.assignment_id = Some(format!("82291a15-4f90-4273-b6bd-64f0ccc52db{i}"));
            ev.expires_at = Some("2027-01-01T00:00:00.123400Z".into());
        }
        ev.status = RunStatus::Converged;
        let e = if i == 3 { 1.0 } else { -1.0 };
        ev.observables = Some(QeObservables {
            nat: 4,
            formula_units_per_cell: 2,
            species_order: vec!["Ni1".into(), "Ni2".into(), "O".into()],
            scf_converged: true,
            scf_iterations: 8,
            e_tot_ev: e,
            e_ev_per_atom: e / 4.,
            e_ev_per_fu: e / 2.,
            smearing_ts_ev: 0.,
            max_force_component_ev_a: 0.,
            forces_ev_a: vec![[0.; 3]; 4],
            stress_kbar: [[0.; 3]; 3],
            pressure_kbar: 0.,
            total_magnetization_mu_b: 0.,
            absolute_magnetization_mu_b: 0.,
            site_magnetization_mu_b: job
                .wu
                .structure
                .sites
                .iter()
                .map(|s| (s.site_id.clone(), 0.))
                .collect::<BTreeMap<_, _>>(),
        });
        for spec in ARTIFACT_SPECS {
            let data = if spec.role == "manifest" {
                job.manifest.as_slice()
            } else {
                spec.filename.as_bytes()
            };
            put(root, data);
            ev.artifacts
                .push(artifact_descriptor(spec.filename, data).unwrap());
        }
        let bytes = unsigned_evidence_jcs(&ev).unwrap();
        let unsigned: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert!(unsigned.get("signature").is_none());
        assert_eq!(unsigned.get("assignment_id").unwrap().is_null(), i == 3);
        assert!(unsigned.get("claim_revision_id").unwrap().is_null());
        fs::write(root.join("unsigned"), to_jcs_bytes(&ev).unwrap()).unwrap();
        ev.signature = Some(kp.sign(&bytes).unwrap());
        assert_eq!(bytes, unsigned_evidence_jcs(&ev).unwrap());
        fs::write(root.join(i.to_string()), to_jcs_bytes(&ev).unwrap()).unwrap();
        ev.observables.as_mut().unwrap().pressure_kbar = 0.1;
        fs::write(root.join("tampered"), to_jcs_bytes(&ev).unwrap()).unwrap();
        ev.observables.as_mut().unwrap().pressure_kbar = f64::NAN;
        assert!(unsigned_evidence_jcs(&ev).is_err());
    }
    let keys = root.join("workers");
    fs::write(&keys, serde_json::to_vec(&workers).unwrap()).unwrap();
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_calcum"))
            .current_dir(root)
            .args(args)
            .args(["--worker-keys", "workers", "--cas-dir", "."])
            .output()
            .unwrap()
    };
    let good = [
        "verify",
        "--claim",
        "claim",
        "--evidence",
        "A=1",
        "--evidence",
        "A=2",
        "--evidence",
        "A=3",
    ];
    let result = run(&good);
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(String::from_utf8_lossy(&result.stdout).contains("replicated_alpha"));
    assert!(!run(&good[..5]).status.success());
    assert!(run(&["compare", "1", "2"]).status.success());
    for bad in ["1", "unsigned", "tampered"] {
        assert!(!run(&["compare", "1", bad]).status.success());
    }
    let mut aliases = claim.clone();
    aliases["claim_id"] = json!("another-claim");
    aliases["workunits"]["primary"]["B"] = claim["workunits"]["primary"]["A"].clone();
    aliases["assertions"][0]["ast"] = json!(["<", ["abs", ["-", "A.e_tot_ev", "B.e_tot_ev"]], 1]);
    fs::write(root.join("claim"), aliases.to_string()).unwrap();
    assert!(!run(&good).status.success());
    let mut split = [
        "verify",
        "--claim",
        "claim",
        "--evidence",
        "A=1",
        "--evidence",
        "B=2",
    ];
    assert!(run(&split).status.success());
    split[6] = "B=1";
    assert!(!run(&split).status.success());
    let mut empty = claim.clone();
    empty["assertions"] = json!([]);
    fs::write(root.join("claim"), empty.to_string()).unwrap();
    assert!(!run(&good).status.success());
    fs::write(root.join("claim"), claim.to_string()).unwrap();
    let mut same = workers.clone();
    same[1]["operator_id"] = json!("op1");
    fs::write(&keys, serde_json::to_vec(&same).unwrap()).unwrap();
    assert!(!run(&good).status.success());
    fs::write(&keys, serde_json::to_vec(&workers).unwrap()).unwrap();
    let sha = sha256_prefixed(b"pw.in");
    let h = &sha[7..];
    fs::write(
        root.join("sha256").join(&h[..2]).join(&h[2..4]).join(h),
        b"wrong",
    )
    .unwrap();
    assert!(!run(&good).status.success());
}

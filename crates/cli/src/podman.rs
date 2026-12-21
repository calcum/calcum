//! Rootless Podman host execution wrapper with hard timeout synthesis and host hybrid PQC signing.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

use calcum_core::crypto::HybridKeypair;
use calcum_core::jcs::{sha256_jcs, to_jcs_bytes};
use calcum_core::qe_pw::validate_qe_scf;
use calcum_core::types::{
    ArtifactDescriptor, EvidenceBundle, ExecutionMode, FailureDiagnostics, InvalidReason,
    ProtocolSpec, RunStatus, WorkUnitSpec, WorkerProfile,
};
use rand::RngCore;
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

use crate::cas::{ingest_out_dir_safe, put_cas_bytes};

pub struct RunOptions {
    pub protocol_path: PathBuf,
    pub workunit_path: PathBuf,
    pub upf_dir: PathBuf,
    pub cas_dir: PathBuf,
    pub image_digest: String,
    pub runtime_bin: String,
    pub seccomp_path: Option<PathBuf>,
    pub key_path: PathBuf,
    pub cpus: u32,
    pub ram_gb: u32,
    pub mpi_ranks: u32,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct LocalKeyFile {
    key_alg: String,
    ed25519_seed_hex: String,
    mldsa65_seed_hex: String,
}

/// Load or initialize the local hybrid Ed25519 + ML-DSA-65 signing key with mode 0600.
pub fn load_or_create_local_key(path: &Path) -> Result<HybridKeypair, String> {
    if path.exists() {
        let text = fs::read_to_string(path).map_err(|e| format!("read key {}: {e}", path.display()))?;
        let kf: LocalKeyFile = serde_json::from_str(&text).map_err(|e| format!("parse key: {e}"))?;
        let ed: [u8; 32] = hex::decode(&kf.ed25519_seed_hex)
            .map_err(|_| String::from("bad ed25519 seed hex"))?
            .try_into()
            .map_err(|_| String::from("bad ed25519 seed len"))?;
        let pq: [u8; 32] = hex::decode(&kf.mldsa65_seed_hex)
            .map_err(|_| String::from("bad mldsa65 seed hex"))?
            .try_into()
            .map_err(|_| String::from("bad mldsa65 seed len"))?;
        return Ok(HybridKeypair::from_seeds(ed, pq));
    }

    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("mkdir key dir: {e}"))?;
    }
    let mut ed = [0u8; 32];
    let mut pq = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut ed);
    rand::thread_rng().fill_bytes(&mut pq);
    let kf = LocalKeyFile {
        key_alg: String::from(calcum_core::crypto::ALG_HYBRID_ED25519_MLDSA65),
        ed25519_seed_hex: hex::encode(ed),
        mldsa65_seed_hex: hex::encode(pq),
    };
    let json = serde_json::to_string_pretty(&kf).unwrap();
    fs::write(path, json).map_err(|e| format!("write key: {e}"))?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(|e| format!("chmod 0600 key: {e}"))?;
    Ok(HybridKeypair::from_seeds(ed, pq))
}

pub fn run_local_podman(opts: &RunOptions) -> Result<(String, PathBuf), String> {
    let p_text = fs::read_to_string(&opts.protocol_path).map_err(|e| format!("read protocol: {e}"))?;
    let w_text = fs::read_to_string(&opts.workunit_path).map_err(|e| format!("read workunit: {e}"))?;
    let protocol: ProtocolSpec = serde_json::from_str(&p_text).map_err(|e| format!("parse protocol: {e}"))?;
    let wu: WorkUnitSpec = serde_json::from_str(&w_text).map_err(|e| format!("parse workunit: {e}"))?;

    validate_qe_scf(&protocol, &wu).map_err(|e| format!("validation failed: {e:?}"))?;
    let pid = sha256_jcs(&protocol).map_err(|e| format!("protocol JCS: {e:?}"))?;
    if wu.protocol_id != pid {
        return Err(format!("workunit.protocol_id {} != computed {pid}", wu.protocol_id));
    }
    let wid = sha256_jcs(&wu).map_err(|e| format!("workunit JCS: {e:?}"))?;

    // Verify local UPFs exist before launching container
    for pin in protocol.upf_by_element.values() {
        let upf_path = opts.upf_dir.join(&pin.filename);
        let bytes = fs::read(&upf_path).map_err(|e| format!("missing UPF {}: {e}", upf_path.display()))?;
        let got = calcum_core::jcs::sha256_prefixed(&bytes);
        if got != pin.sha256 {
            return Err(format!("host UPF {} hash mismatch: got {got}, expected {}", pin.filename, pin.sha256));
        }
    }

    let kp = load_or_create_local_key(&opts.key_path)?;
    let pk = kp.public_key();
    let worker_id = pk.worker_id().map_err(|e| format!("worker_id: {e:?}"))?;

    let job_tag = format!("calcum-job-{}-{}", &wid[7..19], std::process::id());
    let job_root = std::env::temp_dir().join(&job_tag);
    let in_dir = job_root.join("input");
    let out_dir = job_root.join("output");
    fs::create_dir_all(&in_dir).map_err(|e| format!("mkdir in: {e}"))?;
    fs::create_dir_all(&out_dir).map_err(|e| format!("mkdir out: {e}"))?;
    fs::set_permissions(&out_dir, fs::Permissions::from_mode(0o777)).ok();

    fs::write(in_dir.join("protocol.json"), to_jcs_bytes(&protocol).map_err(|e| format!("{e:?}"))?)
        .map_err(|e| format!("write in protocol: {e}"))?;
    fs::write(in_dir.join("workunit.json"), to_jcs_bytes(&wu).map_err(|e| format!("{e:?}"))?)
        .map_err(|e| format!("write in workunit: {e}"))?;

    if opts.runtime_bin != "podman" && opts.runtime_bin != "docker" {
        return Err(format!("unsupported runtime '{}': expected podman or docker", opts.runtime_bin));
    }
    let mut cmd = Command::new(&opts.runtime_bin);
    cmd.args([
        "run", "--rm", "--name", &job_tag,
        "--network=none",
        "--read-only",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        "--user=65534:65534",
        "--pids-limit=256",
        &format!("--cpus={}", opts.cpus),
        &format!("--memory={}g", opts.ram_gb),
        &format!("--memory-swap={}g", opts.ram_gb),
        "--tmpfs", "/work:rw,noexec,nosuid,nodev,size=4g",
    ]);
    if let Some(ref sc) = opts.seccomp_path {
        cmd.arg(format!("--security-opt=seccomp={}", sc.display()));
    }
    cmd.args([
        "-v", &format!("{}:/upf:ro", opts.upf_dir.display()),
        "-v", &format!("{}:/in:ro", in_dir.display()),
        "-v", &format!("{}:/out:rw", out_dir.display()),
        &opts.image_digest,
        "--protocol", "/in/protocol.json",
        "--workunit", "/in/workunit.json",
        "--workunit-id", &wid,
        "--runtime-class", "oci_x86_64",
        "--runtime-digest", &opts.image_digest,
        "--mpi-ranks", &opts.mpi_ranks.to_string(),
        "--out", "/out",
    ]);

    let mut child = cmd.spawn().map_err(|e| format!("spawn podman: {e}"))?;
    let timeout = Duration::from_secs(wu.resources.timeout_s as u64);
    let started = Instant::now();
    let mut timed_out = false;

    loop {
        if let Some(_st) = child.try_wait().map_err(|e| format!("wait podman: {e}"))? {
            break;
        }
        if started.elapsed() >= timeout {
            timed_out = true;
            let _ = Command::new(&opts.runtime_bin).args(["kill", "--signal", "SIGKILL", &job_tag]).status();
            let _ = child.wait();
            break;
        }
        thread::sleep(Duration::from_millis(250));
    }

    // Safely ingest /out via openat + O_NOFOLLOW
    let ingested = ingest_out_dir_safe(&out_dir)?;
    let mut stored_artifacts: Vec<ArtifactDescriptor> = Vec::new();
    for (fname, f) in &ingested {
        if fname == "evidence.json" {
            continue;
        }
        let sha = put_cas_bytes(&opts.cas_dir, &f.bytes)?;
        let (role, mt) = match fname.as_str() {
            "manifest.json" => ("manifest", "application/json"),
            "pw.in" => ("qe_input", "text/plain"),
            "data-file-schema.xml" => ("qe_xml", "application/xml"),
            "pw.out" => ("qe_stdout", "text/plain"),
            _ => continue,
        };
        stored_artifacts.push(ArtifactDescriptor {
            role: role.into(),
            media_type: mt.into(),
            sha256: sha.clone(),
            size_bytes: f.size_bytes,
            uri: format!("cas://{sha}"),
        });
    }

    let now_rfc = OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .unwrap_or_else(|_| String::from("1970-01-01T00:00:00Z"));

    let mut evidence: EvidenceBundle = if timed_out {
        EvidenceBundle {
            schema_version: String::from("0.4"),
            engine: wu.engine,
            task: wu.task,
            execution_mode: ExecutionMode::Local,
            assignment_id: None,
            workunit_id: wid,
            claim_revision_id: None,
            protocol_id: pid,
            worker_id: worker_id.clone(),
            worker_profile: WorkerProfile::LinuxOci,
            runtime_class: String::from("oci_x86_64"),
            runtime_digest: opts.image_digest.clone(),
            created_at: now_rfc,
            expires_at: None,
            parser_version: String::from("calcum-host-timeout-0.1.0"),
            status: RunStatus::Timeout,
            invalid_reasons: vec![InvalidReason {
                code: "wall_timeout".into(),
                field: "timeout_s".into(),
                threshold: Some(wu.resources.timeout_s as f64),
                observed: Some(started.elapsed().as_secs_f64()),
            }],
            failure_diagnostics: Some(FailureDiagnostics { last_scf_iter: None, exit_code: Some(137), stderr_tail_sha256: None }),
            upf_metadata: Vec::new(),
            observables: None,
            artifacts: stored_artifacts,
            signature: None,
        }
    } else {
        let ev_file = ingested
            .get("evidence.json")
            .ok_or_else(|| String::from("container exited without /out/evidence.json"))?;
        let mut ev: EvidenceBundle =
            serde_json::from_slice(&ev_file.bytes).map_err(|e| format!("parse /out/evidence.json: {e}"))?;
        ev.worker_id = worker_id.clone();
        ev.execution_mode = ExecutionMode::Local;
        ev.assignment_id = None;
        ev.claim_revision_id = None;
        ev.expires_at = None;
        ev.artifacts = stored_artifacts;
        ev.signature = None;
        ev
    };

    // Host-side hybrid Ed25519 + ML-DSA-65 signing over canonical JCS bytes (excluding signature)
    let unsigned_jcs = to_jcs_bytes(&evidence).map_err(|e| format!("unsigned JCS: {e:?}"))?;
    let sig = kp.sign(&unsigned_jcs).map_err(|e| format!("hybrid sign: {e:?}"))?;
    evidence.signature = Some(sig);

    let signed_jcs = to_jcs_bytes(&evidence).map_err(|e| format!("signed JCS: {e:?}"))?;
    let ev_cas_sha = put_cas_bytes(&opts.cas_dir, &signed_jcs)?;
    let ev_cas_path = crate::cas::cas_path_for(&opts.cas_dir, &ev_cas_sha)?;

    let _ = fs::remove_dir_all(&job_root);
    Ok((ev_cas_sha, ev_cas_path))
}

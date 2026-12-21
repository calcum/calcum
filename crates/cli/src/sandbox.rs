//! Native Linux bubblewrap (`bwrap`) + locked conda-forge runtime executor,
//! with hard wall-clock timeout synthesis and host hybrid Ed25519 + ML-DSA-65 signing.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

use calcum_core::crypto::HybridKeypair;
use calcum_core::jcs::{sha256_jcs, sha256_prefixed, to_jcs_bytes};
use calcum_core::qe_pw::validate_qe_scf;
use calcum_core::types::{
    ArtifactDescriptor, EvidenceBundle, ExecutionMode, FailureDiagnostics, InvalidReason,
    ProtocolSpec, RunStatus, WorkUnitSpec, WorkerProfile,
};
use rand::RngCore;
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

use crate::cas::{ingest_out_dir_safe, put_cas_bytes};

#[derive(Debug, serde::Deserialize)]
#[allow(dead_code)]
pub struct RuntimeLockPackage {
    pub name: String,
    pub version: String,
    pub url: String,
    pub sha256: String,
    pub md5: String,
}

#[derive(Debug, serde::Deserialize)]
#[allow(dead_code)]
pub struct RuntimeLock {
    pub schema_version: String,
    pub runtime_id: String,
    pub runtime_class: String,
    pub engine: String,
    pub engine_version: String,
    pub pwx_sha256: String,
    pub micromamba_version: String,
    pub micromamba_linux_64_sha256: String,
    pub packages: Vec<RuntimeLockPackage>,
}

pub struct RunOptions {
    pub protocol_path: PathBuf,
    pub workunit_path: PathBuf,
    pub upf_dir: PathBuf,
    pub cas_dir: PathBuf,
    pub env_dir: PathBuf,
    pub lock_path: PathBuf,
    pub entry_bin: PathBuf,
    pub runtime_mode: String, // "bwrap" | "direct"
    pub systemd_limits: bool,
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

/// Install a SHA-256-locked conda-forge solver environment using verified micromamba.
pub fn install_runtime(lock_path: &Path, env_dir: &Path, micromamba_bin: &Path) -> Result<String, String> {
    let lock_bytes = fs::read(lock_path).map_err(|e| format!("read lock {}: {e}", lock_path.display()))?;
    let lock: RuntimeLock = serde_json::from_slice(&lock_bytes).map_err(|e| format!("parse lock: {e}"))?;

    if !micromamba_bin.exists() {
        if let Some(parent) = micromamba_bin.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("mkdir micromamba dir: {e}"))?;
        }
        let dl_cmd = format!(
            "curl -LsS https://micro.mamba.pm/api/micromamba/linux-64/{} | tar -xvj -C {} --strip-components=1 bin/micromamba",
            lock.micromamba_version,
            micromamba_bin.parent().unwrap().display()
        );
        let status = Command::new("sh")
            .args(["-c", &dl_cmd])
            .status()
            .map_err(|e| format!("download micromamba: {e}"))?;
        if !status.success() {
            return Err(String::from("failed to download micromamba"));
        }
    }

    let mm_bytes = fs::read(micromamba_bin).map_err(|e| format!("read micromamba: {e}"))?;
    let mm_sha = sha256_prefixed(&mm_bytes);
    if mm_sha != lock.micromamba_linux_64_sha256 {
        return Err(format!(
            "micromamba SHA-256 mismatch: got {mm_sha}, expected {}",
            lock.micromamba_linux_64_sha256
        ));
    }

    let mut explicit = String::from("@EXPLICIT\n");
    for p in &lock.packages {
        explicit.push_str(&format!("{}#{}\n", p.url, p.md5));
    }
    let tmp_explicit = std::env::temp_dir().join(format!("calcum-explicit-{}.txt", std::process::id()));
    fs::write(&tmp_explicit, &explicit).map_err(|e| format!("write explicit file: {e}"))?;

    let mamba_root = env_dir
        .parent()
        .unwrap_or_else(|| Path::new("/tmp"))
        .join("mamba-cache");
    let status = Command::new(micromamba_bin)
        .env("MAMBA_ROOT_PREFIX", &mamba_root)
        .args(["create", "-y", "-p"])
        .arg(env_dir)
        .arg("--file")
        .arg(&tmp_explicit)
        .status()
        .map_err(|e| format!("spawn micromamba: {e}"))?;
    let _ = fs::remove_file(&tmp_explicit);
    if !status.success() {
        return Err(String::from("micromamba create failed"));
    }

    let pwx_path = env_dir.join("bin").join("pw.x");
    let pwx_bytes = fs::read(&pwx_path).map_err(|e| format!("read {}: {e}", pwx_path.display()))?;
    let pwx_sha = sha256_prefixed(&pwx_bytes);
    if pwx_sha != lock.pwx_sha256 {
        return Err(format!(
            "installed pw.x SHA-256 mismatch: got {pwx_sha}, expected {}",
            lock.pwx_sha256
        ));
    }

    Ok(sha256_prefixed(&lock_bytes))
}

pub fn run_sandbox(opts: &RunOptions) -> Result<(String, PathBuf), String> {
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

    // Verify runtime lock and pw.x binary SHA-256 BEFORE launching
    let lock_bytes = fs::read(&opts.lock_path).map_err(|e| format!("read lock {}: {e}", opts.lock_path.display()))?;
    let lock: RuntimeLock = serde_json::from_slice(&lock_bytes).map_err(|e| format!("parse lock: {e}"))?;
    let lock_sha = sha256_prefixed(&lock_bytes);

    if lock.engine != protocol.engine || lock.engine_version != protocol.engine_version {
        return Err(format!(
            "runtime lock engine {} {} does not match protocol {} {}",
            lock.engine, lock.engine_version, protocol.engine, protocol.engine_version
        ));
    }
    if !protocol.allowed_runtime_classes.contains(&lock.runtime_class) {
        return Err(format!(
            "runtime_class '{}' is not allowed by protocol ({:?})",
            lock.runtime_class, protocol.allowed_runtime_classes
        ));
    }

    let env_dir = fs::canonicalize(&opts.env_dir)
        .map_err(|e| format!("env_dir {} not found: {e}", opts.env_dir.display()))?;
    let pwx_path = env_dir.join("bin").join("pw.x");
    let pwx_bytes = fs::read(&pwx_path).map_err(|e| format!("missing {}: {e}", pwx_path.display()))?;
    let got_pwx = sha256_prefixed(&pwx_bytes);
    if got_pwx != lock.pwx_sha256 {
        return Err(format!(
            "pw.x SHA-256 mismatch: got {got_pwx}, expected {}",
            lock.pwx_sha256
        ));
    }

    let entry_bin = fs::canonicalize(&opts.entry_bin)
        .map_err(|e| format!("calcum-entry binary {} not found: {e}", opts.entry_bin.display()))?;
    let upf_dir = fs::canonicalize(&opts.upf_dir)
        .map_err(|e| format!("upf_dir {} not found: {e}", opts.upf_dir.display()))?;

    // Verify every protocol UPF exists and matches pinned SHA-256 on the host
    for pin in protocol.upf_by_element.values() {
        let upf_path = upf_dir.join(&pin.filename);
        let bytes = fs::read(&upf_path).map_err(|e| format!("missing UPF {}: {e}", upf_path.display()))?;
        let got = sha256_prefixed(&bytes);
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

    fs::write(in_dir.join("protocol.json"), to_jcs_bytes(&protocol).map_err(|e| format!("{e:?}"))?)
        .map_err(|e| format!("write in protocol: {e}"))?;
    fs::write(in_dir.join("workunit.json"), to_jcs_bytes(&wu).map_err(|e| format!("{e:?}"))?)
        .map_err(|e| format!("write in workunit: {e}"))?;

    let (worker_profile, profile_str) = match opts.runtime_mode.as_str() {
        "bwrap" => (WorkerProfile::LinuxBwrap, "linux_bwrap"),
        "direct" => (WorkerProfile::ColabEphemeral, "colab_ephemeral"),
        other => return Err(format!("unsupported runtime '{other}': expected bwrap or direct")),
    };

    let mut cmd = if opts.runtime_mode == "bwrap" {
        let mut c = if opts.systemd_limits {
            let mut s = Command::new("systemd-run");
            s.args([
                "--user",
                "--scope",
                "-q",
                "-p",
                &format!("MemoryMax={}G", opts.ram_gb),
                "-p",
                &format!("CPUQuota={}%", opts.cpus * 100),
                "bwrap",
            ]);
            s
        } else {
            Command::new("bwrap")
        };

        c.args([
            "--unshare-net",
            "--unshare-pid",
            "--unshare-uts",
            "--die-with-parent",
            "--new-session",
            "--clearenv",
            "--ro-bind", "/usr", "/usr",
            "--ro-bind", "/lib", "/lib",
        ]);
        if Path::new("/lib64").exists() {
            c.args(["--ro-bind", "/lib64", "/lib64"]);
        }
        c.arg("--ro-bind").arg(&env_dir).arg(&env_dir);
        c.arg("--ro-bind").arg(&entry_bin).arg("/opt/calcum/calcum-entry");
        c.arg("--ro-bind").arg(&upf_dir).arg("/upf");
        c.arg("--ro-bind").arg(&in_dir).arg("/in");
        c.arg("--bind").arg(&out_dir).arg("/out");
        c.args([
            "--proc", "/proc",
            "--dev", "/dev",
            "--tmpfs", "/tmp",
            "--tmpfs", "/work",
            "--chdir", "/work",
            "--setenv", "PATH", &format!("{}/bin:/opt/calcum:/usr/bin:/bin", env_dir.display()),
            "--setenv", "HOME", "/tmp",
            "--setenv", "TMPDIR", "/tmp",
            "--setenv", "USER", "calcum",
            "--setenv", "OMP_NUM_THREADS", "1",
            "--setenv", "OPENBLAS_NUM_THREADS", "1",
            "--setenv", "OMPI_MCA_btl", "self,vader",
            "--setenv", "OMPI_MCA_btl_vader_single_copy_mechanism", "none",
            "--setenv", "OMPI_MCA_pml", "ob1",
            "--setenv", "OMPI_MCA_plm_rsh_agent", "",
            "--",
            "/opt/calcum/calcum-entry",
            "--protocol", "/in/protocol.json",
            "--workunit", "/in/workunit.json",
            "--workunit-id", &wid,
            "--upf-dir", "/upf",
            "--work-dir", "/work",
            "--out-dir", "/out",
            "--runtime-class", &lock.runtime_class,
            "--runtime-digest", &lock_sha,
            "--worker-profile", profile_str,
            "--mpi-ranks", &opts.mpi_ranks.to_string(),
        ]);
        c
    } else {
        let work_dir = job_root.join("work");
        fs::create_dir_all(&work_dir).map_err(|e| format!("mkdir work: {e}"))?;
        let mut c = Command::new(&entry_bin);
        c.env("PATH", format!("{}/bin:/usr/bin:/bin", env_dir.display()))
            .env("OMP_NUM_THREADS", "1")
            .env("OPENBLAS_NUM_THREADS", "1")
            .arg("--protocol").arg(in_dir.join("protocol.json"))
            .arg("--workunit").arg(in_dir.join("workunit.json"))
            .arg("--workunit-id").arg(&wid)
            .arg("--upf-dir").arg(&upf_dir)
            .arg("--work-dir").arg(&work_dir)
            .arg("--out-dir").arg(&out_dir)
            .arg("--runtime-class").arg(&lock.runtime_class)
            .arg("--runtime-digest").arg(&lock_sha)
            .arg("--worker-profile").arg(profile_str)
            .arg("--mpi-ranks").arg(opts.mpi_ranks.to_string());
        c
    };

    let mut child = cmd.spawn().map_err(|e| format!("spawn {}: {e}", opts.runtime_mode))?;
    let timeout = Duration::from_secs(wu.resources.timeout_s as u64);
    let started = Instant::now();
    let mut timed_out = false;

    loop {
        if let Some(_st) = child.try_wait().map_err(|e| format!("wait child: {e}"))? {
            break;
        }
        if started.elapsed() >= timeout {
            timed_out = true;
            let _ = child.kill();
            let _ = child.wait();
            break;
        }
        thread::sleep(Duration::from_millis(250));
    }

    // Safely ingest /out via openat + O_NOFOLLOW + regular-file + st_nlink==1 + 16/32 MiB caps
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
            worker_profile,
            runtime_class: lock.runtime_class.clone(),
            runtime_digest: lock_sha,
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
            .ok_or_else(|| String::from("sandbox exited without /out/evidence.json"))?;
        let mut ev: EvidenceBundle =
            serde_json::from_slice(&ev_file.bytes).map_err(|e| format!("parse /out/evidence.json: {e}"))?;
        ev.worker_id = worker_id.clone();
        ev.worker_profile = worker_profile;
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

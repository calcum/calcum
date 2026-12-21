use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};

use calcum_core::jcs::{sha256_jcs, sha256_prefixed, to_jcs_bytes};
use calcum_core::qe_pw::{generate_pw_in, parse_qe_scf, QeError};
use calcum_core::types::{
    ArtifactDescriptor, EvidenceBundle, ExecutionMode, FailureDiagnostics, InvalidReason,
    ProtocolSpec, RunStatus, UpfHeaderMeta, WorkUnitSpec, WorkerProfile,
};
use clap::Parser;
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

const MAX_MANIFEST_BYTES: usize = 256 * 1024;
const PARSER_VERSION: &str = "calcum-qe-0.1.0";

#[derive(Parser)]
#[command(name = "calcum-entry", version, about = "Calcum sandboxed solver entrypoint (qe-pw scf)")]
struct Args {
    #[arg(long)]
    protocol: PathBuf,
    #[arg(long)]
    workunit: PathBuf,
    #[arg(long)]
    workunit_id: String,
    #[arg(long, default_value = "/upf")]
    upf_dir: PathBuf,
    #[arg(long, default_value = "/work")]
    work_dir: PathBuf,
    #[arg(long, default_value = "/out")]
    out_dir: PathBuf,
    #[arg(long, default_value = "conda_qe72_x86_64")]
    runtime_class: String,
    #[arg(long, default_value = "local-dev")]
    runtime_digest: String,
    #[arg(long, default_value = "linux_bwrap")]
    worker_profile: String,
    #[arg(long, default_value_t = 1)]
    mpi_ranks: u32,
}

fn read_bounded(path: &Path) -> Result<String, String> {
    let meta = fs::metadata(path).map_err(|e| format!("stat {}: {e}", path.display()))?;
    if meta.len() as usize > MAX_MANIFEST_BYTES {
        return Err(format!("{} exceeds 256 KiB cap", path.display()));
    }
    fs::read_to_string(path).map_err(|e| format!("read {}: {e}", path.display()))
}

fn parse_upf_meta(path: &Path, expected_sha: &str, expected_el: &str) -> Result<UpfHeaderMeta, String> {
    let bytes = fs::read(path).map_err(|e| format!("read UPF {}: {e}", path.display()))?;
    let actual_sha = sha256_prefixed(&bytes);
    if actual_sha != expected_sha {
        return Err(format!(
            "UPF {} hash mismatch: got {actual_sha}, expected {expected_sha}",
            path.display()
        ));
    }
    let text = String::from_utf8_lossy(&bytes);
    let extract = |key: &str| -> Option<String> {
        for pat in [format!("{key}=\""), format!("{key} = \"")] {
            if let Some(pos) = text.find(&pat) {
                let rest = &text[pos + pat.len()..];
                if let Some(end) = rest.find('"') {
                    return Some(rest[..end].trim().to_string());
                }
            }
        }
        None
    };
    let element = extract("element").unwrap_or_else(|| expected_el.to_string());
    let functional = extract("functional").unwrap_or_else(|| String::from("UNKNOWN"));
    let pseudo_type = extract("pseudo_type").unwrap_or_else(|| String::from("UNKNOWN"));
    let z_valence = extract("z_valence").and_then(|s| s.parse::<f64>().ok()).unwrap_or(0.0);

    Ok(UpfHeaderMeta {
        element,
        functional,
        z_valence,
        pseudo_type,
        sha256: actual_sha,
    })
}

fn artifact_desc(role: &str, media_type: &str, path: &Path) -> Result<ArtifactDescriptor, String> {
    let bytes = fs::read(path).map_err(|e| format!("read artifact {}: {e}", path.display()))?;
    let sha = sha256_prefixed(&bytes);
    Ok(ArtifactDescriptor {
        role: role.to_string(),
        media_type: media_type.to_string(),
        sha256: sha.clone(),
        size_bytes: bytes.len() as u64,
        uri: format!("cas://{sha}"),
    })
}

fn main() -> ExitCode {
    let args = Args::parse();
    match execute(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("calcum-entry error: {msg}");
            ExitCode::FAILURE
        }
    }
}

fn execute(args: &Args) -> Result<(), String> {
    let p_text = read_bounded(&args.protocol)?;
    let w_text = read_bounded(&args.workunit)?;
    let protocol: ProtocolSpec = serde_json::from_str(&p_text).map_err(|e| format!("protocol JSON: {e}"))?;
    let wu: WorkUnitSpec = serde_json::from_str(&w_text).map_err(|e| format!("workunit JSON: {e}"))?;

    let computed_pid = sha256_jcs(&protocol).map_err(|e| format!("protocol JCS: {e:?}"))?;
    if wu.protocol_id != computed_pid {
        return Err(format!("workunit.protocol_id {} != computed {computed_pid}", wu.protocol_id));
    }
    let computed_wid = sha256_jcs(&wu).map_err(|e| format!("workunit JCS: {e:?}"))?;
    if args.workunit_id != computed_wid {
        return Err(format!("--workunit-id {} != computed {computed_wid}", args.workunit_id));
    }

    // Verify every referenced UPF against protocol SHA-256 BEFORE launching pw.x
    let mut upf_meta = Vec::new();
    for (el, pin) in &protocol.upf_by_element {
        if pin.filename.contains('/') || pin.filename.contains("..") {
            return Err(format!("unsafe UPF filename: {}", pin.filename));
        }
        let p = args.upf_dir.join(&pin.filename);
        upf_meta.push(parse_upf_meta(&p, &pin.sha256, el)?);
    }

    let pw_in = generate_pw_in(&protocol, &wu).map_err(|e| format!("generate pw.in: {e:?}"))?;
    fs::create_dir_all(&args.out_dir).map_err(|e| format!("mkdir out: {e}"))?;
    fs::create_dir_all(&args.work_dir).map_err(|e| format!("mkdir work: {e}"))?;

    let manifest_out = args.out_dir.join("manifest.json");
    let pw_in_out = args.out_dir.join("pw.in");
    let pw_out_path = args.out_dir.join("pw.out");
    let xml_out_path = args.out_dir.join("data-file-schema.xml");
    let err_path = args.work_dir.join("pw.err");

    let canonical_wu_bytes = to_jcs_bytes(&wu).map_err(|e| format!("jcs wu: {e:?}"))?;
    fs::write(&manifest_out, &canonical_wu_bytes).map_err(|e| format!("write manifest.json: {e}"))?;
    fs::write(&pw_in_out, &pw_in).map_err(|e| format!("write pw.in: {e}"))?;

    // Launch Quantum ESPRESSO pw.x
    let stdout_file = fs::File::create(&pw_out_path).map_err(|e| format!("create pw.out: {e}"))?;
    let stderr_file = fs::File::create(&err_path).map_err(|e| format!("create pw.err: {e}"))?;

    let mut cmd = if args.mpi_ranks > 1 {
        let mut c = Command::new("mpirun");
        c.args(["--oversubscribe", "-np", &args.mpi_ranks.to_string(), "pw.x", "-in"]);
        c.arg(&pw_in_out);
        c
    } else {
        let mut c = Command::new("pw.x");
        c.arg("-in").arg(&pw_in_out);
        c
    };
    cmd.env("OMP_NUM_THREADS", "1")
        .env("OPENBLAS_NUM_THREADS", "1")
        .env("OMPI_MCA_btl", "self,vader")
        .env("OMPI_MCA_btl_vader_single_copy_mechanism", "none")
        .env("OMPI_MCA_pml", "ob1")
        .env("OMPI_MCA_plm_rsh_agent", "")
        .stdout(Stdio::from(stdout_file))
        .stderr(Stdio::from(stderr_file));

    let exit_status = cmd.status().map_err(|e| format!("spawn pw.x: {e}"))?;
    let exit_code = exit_status.code();

    // Locate QE 7.2 XML output
    let xml_candidates = [
        args.work_dir.join("calcum.save").join("data-file-schema.xml"),
        args.work_dir.join("calcum.xml"),
    ];
    let mut xml_found = false;
    for cand in &xml_candidates {
        if cand.exists() {
            fs::copy(cand, &xml_out_path).map_err(|e| format!("copy xml: {e}"))?;
            xml_found = true;
            break;
        }
    }

    let stderr_bytes = fs::read(&err_path).unwrap_or_default();
    let stderr_sha = if stderr_bytes.is_empty() { None } else { Some(sha256_prefixed(&stderr_bytes)) };

    let mut artifacts = vec![
        artifact_desc("manifest", "application/json", &manifest_out)?,
        artifact_desc("qe_input", "text/plain", &pw_in_out)?,
        artifact_desc("qe_stdout", "text/plain", &pw_out_path)?,
    ];
    if xml_found {
        artifacts.push(artifact_desc("qe_xml", "application/xml", &xml_out_path)?);
    }

    let (status, observables, invalid_reasons, failure_diagnostics) = if xml_found && exit_status.success() {
        let xml_s = fs::read_to_string(&xml_out_path).map_err(|e| format!("read xml: {e}"))?;
        let out_s = fs::read_to_string(&pw_out_path).map_err(|e| format!("read pw.out: {e}"))?;
        match parse_qe_scf(&xml_s, &out_s, &wu) {
            Ok(obs) => (RunStatus::Converged, Some(obs), Vec::new(), None),
            Err(QeError::NotConverged) => (
                RunStatus::FailedConvergence,
                None,
                vec![InvalidReason { code: "scf_not_converged".into(), field: "scf_conv".into(), threshold: None, observed: None }],
                Some(FailureDiagnostics { last_scf_iter: None, exit_code, stderr_tail_sha256: stderr_sha }),
            ),
            Err(QeError::ConsistencyMismatch(msg)) => (
                RunStatus::InvalidPhysics,
                None,
                vec![InvalidReason { code: "xml_stdout_mismatch".into(), field: msg, threshold: None, observed: None }],
                Some(FailureDiagnostics { last_scf_iter: None, exit_code, stderr_tail_sha256: stderr_sha }),
            ),
            Err(other) => (
                RunStatus::EngineError,
                None,
                vec![InvalidReason { code: "parse_error".into(), field: format!("{other:?}"), threshold: None, observed: None }],
                Some(FailureDiagnostics { last_scf_iter: None, exit_code, stderr_tail_sha256: stderr_sha }),
            ),
        }
    } else {
        (
            RunStatus::EngineError,
            None,
            vec![InvalidReason {
                code: "solver_nonzero_or_missing_xml".into(),
                field: "pw.x".into(),
                threshold: Some(0.0),
                observed: exit_code.map(|c| c as f64),
            }],
            Some(FailureDiagnostics { last_scf_iter: None, exit_code, stderr_tail_sha256: stderr_sha }),
        )
    };

    let created_at = OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .unwrap_or_else(|_| String::from("1970-01-01T00:00:00Z"));

    let evidence = EvidenceBundle {
        schema_version: String::from("0.4"),
        engine: wu.engine,
        task: wu.task,
        execution_mode: ExecutionMode::Local,
        assignment_id: None,
        workunit_id: computed_wid,
        claim_revision_id: None,
        protocol_id: computed_pid,
        worker_id: String::from("wk_00000000000000000000000000000000"), // Replaced & signed by host
        worker_profile: match args.worker_profile.as_str() {
            "colab_ephemeral" => WorkerProfile::ColabEphemeral,
            "chaos_unikernel" => WorkerProfile::ChaosUnikernel,
            _ => WorkerProfile::LinuxBwrap,
        },
        runtime_class: args.runtime_class.clone(),
        runtime_digest: args.runtime_digest.clone(),
        created_at,
        expires_at: None,
        parser_version: String::from(PARSER_VERSION),
        status,
        invalid_reasons,
        failure_diagnostics,
        upf_metadata: upf_meta,
        observables,
        artifacts,
        signature: None,
    };

    let ev_bytes = to_jcs_bytes(&evidence).map_err(|e| format!("evidence JCS: {e:?}"))?;
    fs::write(args.out_dir.join("evidence.json"), ev_bytes).map_err(|e| format!("write evidence.json: {e}"))?;
    Ok(())
}

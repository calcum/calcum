use calcum_core::jcs::{sha256_prefixed, to_jcs_bytes};
use calcum_core::qe_pw::generate_pw_in_with_dirs;
use calcum_core::types::*;
use calcum_entry::result::{classify, envelope};
use calcum_entry::{Job, MAX_JSON, bounded, directory, read_bounded, regular_at, write_new};
use clap::Parser;
use rustix::fs::CWD;
use std::fs::{self, File};
use std::io::{self, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

#[derive(Parser)]
#[command(
    name = "calcum-entry",
    version,
    about = "Calcum sandboxed solver entrypoint (qe-pw scf)"
)]
struct Args {
    #[arg(long)]
    protocol: PathBuf,
    #[arg(long)]
    workunit: PathBuf,
    #[arg(long)]
    workunit_id: String,
    #[arg(long)]
    env_dir: PathBuf,
    #[arg(long, default_value = "/upf")]
    upf_dir: PathBuf,
    #[arg(long, default_value = "/work")]
    work_dir: PathBuf,
    #[arg(long, default_value = "/out")]
    out_dir: PathBuf,
    #[arg(long, default_value = "conda_qe72_x86_64")]
    runtime_class: String,
    #[arg(long)]
    runtime_digest: String,
    #[arg(long, default_value = "linux_bwrap")]
    worker_profile: String,
    #[arg(long, default_value_t = 1)]
    mpi_ranks: u32,
}

fn main() -> ExitCode {
    match execute(Args::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("calcum-entry error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn stderr_digest(path: &Path) -> Result<Option<String>, String> {
    let mut file = regular_at(CWD, path).map_err(|e| e.to_string())?;
    let offset = file
        .metadata()
        .map_err(|e| e.to_string())?
        .len()
        .saturating_sub(8192);
    file.seek(SeekFrom::Start(offset))
        .map_err(|e| e.to_string())?;
    let tail = bounded(file, 8192)?;
    Ok((!tail.is_empty()).then(|| sha256_prefixed(&tail)))
}

fn xml_file(work: &Path) -> io::Result<Option<File>> {
    let primary = directory(&work.join("calcum.save"))
        .and_then(|d| regular_at(d, Path::new("data-file-schema.xml")));
    match primary {
        Ok(f) => return Ok(Some(f)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    match regular_at(directory(work)?, Path::new("calcum.xml")) {
        Ok(f) => Ok(Some(f)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

fn execute(args: Args) -> Result<(), String> {
    let job = Job::load(&args.protocol, &args.workunit)?;
    if args.workunit_id != job.wid
        || !valid_sha256(&args.runtime_digest)
        || !job
            .protocol
            .allowed_runtime_classes
            .contains(&args.runtime_class)
    {
        return Err("job ID, runtime digest or class mismatch".into());
    }
    if !args.env_dir.is_absolute() || args.mpi_ranks == 0 {
        return Err("expected absolute runtime prefix and positive ranks".into());
    }
    let profile = match args.worker_profile.as_str() {
        "linux_bwrap" => WorkerProfile::LinuxBwrap,
        "colab_ephemeral" => WorkerProfile::ColabEphemeral,
        _ => return Err("unsupported profile".into()),
    };
    let headers = job.upfs(&args.upf_dir, None)?;
    let input = generate_pw_in_with_dirs(
        &job.protocol,
        &job.wu,
        args.work_dir.to_str().ok_or("work path")?,
        args.upf_dir.to_str().ok_or("UPF path")?,
    )
    .map_err(|e| format!("{e:?}"))?;
    fs::create_dir_all(&args.out_dir).map_err(|e| e.to_string())?;
    fs::create_dir_all(&args.work_dir).map_err(|e| e.to_string())?;
    let pw_in = args.out_dir.join("pw.in");
    let pw_out = args.out_dir.join("pw.out");
    let err = args.work_dir.join("pw.err");
    write_new(&args.out_dir.join("manifest.json"), &job.manifest)?;
    write_new(&pw_in, input.as_bytes())?;
    let bin = args.env_dir.join("bin");
    let pw = bin.join("pw.x");
    let mut cmd = if args.mpi_ranks > 1 {
        let mut c = Command::new(bin.join("mpirun"));
        c.args(["--oversubscribe", "-np"])
            .arg(args.mpi_ranks.to_string())
            .arg(pw);
        c
    } else {
        Command::new(pw)
    };
    let status = cmd
        .arg("-in")
        .arg(&pw_in)
        .current_dir(&args.work_dir)
        .env("OMP_NUM_THREADS", "1")
        .env("OPENBLAS_NUM_THREADS", "1")
        .env("OMPI_MCA_btl", "self,vader")
        .env("OMPI_MCA_btl_vader_single_copy_mechanism", "none")
        .env("OMPI_MCA_pml", "ob1")
        .env("OMPI_MCA_plm_rsh_agent", "")
        .stdout(File::create_new(&pw_out).map_err(|e| e.to_string())?)
        .stderr(File::create_new(&err).map_err(|e| e.to_string())?)
        .status()
        .map_err(|e| format!("launch solver: {e}"))?;
    let out = read_bounded(&pw_out, MAX_SINGLE_ARTIFACT_BYTES)?;
    let used = (job.manifest.len() + input.len() + out.len()) as u64;
    let remaining = MAX_AGGREGATE_OUT_BYTES
        .checked_sub(used)
        .ok_or("oversized outputs")?;
    let xml = xml_file(&args.work_dir)
        .map_err(|e| e.to_string())?
        .map(|f| bounded(f, remaining.min(MAX_SINGLE_ARTIFACT_BYTES)))
        .transpose()?;
    let mut ev = envelope(
        &job,
        profile,
        args.runtime_class,
        args.runtime_digest,
        headers,
    )?;
    ev.artifacts
        .push(artifact_descriptor("manifest.json", &job.manifest)?);
    ev.artifacts
        .push(artifact_descriptor("pw.in", input.as_bytes())?);
    ev.artifacts.push(artifact_descriptor("pw.out", &out)?);
    if let Some(data) = &xml {
        ev.artifacts
            .push(artifact_descriptor("data-file-schema.xml", data)?);
        write_new(&args.out_dir.join("data-file-schema.xml"), data)?;
    }
    classify(
        &job,
        &mut ev,
        status.code(),
        stderr_digest(&err)?,
        &out,
        xml.as_deref(),
    )?;
    validate_evidence_bundle(&ev)?;
    let bytes = to_jcs_bytes(&ev).map_err(|e| e.to_string())?;
    if bytes.len() as u64 > MAX_JSON
        || ev.artifacts.iter().map(|a| a.size_bytes).sum::<u64>() + bytes.len() as u64
            > MAX_AGGREGATE_OUT_BYTES
    {
        return Err("oversized evidence output".into());
    }
    write_new(&args.out_dir.join(EVIDENCE_FILE), &bytes)
}

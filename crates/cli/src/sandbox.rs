//! Host validation, solver launch and signing. Never sign a deserialized
//! sandbox envelope: reconstruct it independently from the job and artifacts.
use crate::{cas, key, runtime};
use calcum_core::jcs::{to_jcs_bytes, unsigned_evidence_jcs};
use calcum_core::qe_pw::generate_pw_in_with_dirs;
use calcum_core::types::*;
use calcum_entry::result::{classify, envelope};
use calcum_entry::{Job, MAX_JSON, parse_json, write_new};
use std::fs;
use std::io;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

#[derive(clap::Args)]
pub struct Lease {
    /// Hub-assigned runs require --assignment-id and --expires-at
    #[arg(long, default_value = "local", value_parser = ["local", "hub_assigned"])]
    execution_mode: String,
    #[arg(
        long,
        value_name = "UUID",
        required_if_eq("execution_mode", "hub_assigned")
    )]
    assignment_id: Option<String>,
    /// Immutable hub-issued hard deadline, not the heartbeat expiry
    #[arg(
        long,
        value_name = "RFC3339",
        required_if_eq("execution_mode", "hub_assigned")
    )]
    expires_at: Option<String>,
}

pub fn validate_lease(
    mode: ExecutionMode,
    assignment: Option<&str>,
    expires: Option<&str>,
) -> Result<(), String> {
    if mode == ExecutionMode::Local {
        return if assignment.is_none() && expires.is_none() {
            Ok(())
        } else {
            Err("lease fields require hub_assigned".into())
        };
    }
    let id = assignment.ok_or("hub_assigned requires --assignment-id")?;
    if id.len() != 36 || uuid::Uuid::parse_str(id).is_err() {
        return Err("invalid assignment UUID".into());
    }
    let deadline = expires.ok_or("hub_assigned requires --expires-at")?;
    // time's Rfc3339 parser alone accepts an arbitrary date/time separator.
    if !matches!(deadline.as_bytes().get(10), Some(b'T' | b't'))
        || OffsetDateTime::parse(deadline, &Rfc3339).is_err()
    {
        return Err("invalid RFC3339 expiry".into());
    }
    Ok(())
}
impl Lease {
    fn mode(&self) -> Result<ExecutionMode, String> {
        let mode = match self.execution_mode.as_str() {
            "local" => ExecutionMode::Local,
            "hub_assigned" => ExecutionMode::HubAssigned,
            _ => return Err("invalid execution mode".into()),
        };
        validate_lease(
            mode,
            self.assignment_id.as_deref(),
            self.expires_at.as_deref(),
        )?;
        Ok(mode)
    }
    fn apply(&self, ev: &mut EvidenceBundle) -> Result<(), String> {
        ev.execution_mode = self.mode()?;
        ev.assignment_id.clone_from(&self.assignment_id);
        ev.claim_revision_id = None;
        ev.expires_at.clone_from(&self.expires_at);
        Ok(())
    }
}

pub struct RunOptions {
    pub protocol_path: PathBuf,
    pub workunit_path: PathBuf,
    pub upf_dir: PathBuf,
    pub cas_dir: PathBuf,
    pub env_dir: PathBuf,
    pub lock_path: PathBuf,
    pub runtime_receipt: Option<PathBuf>,
    pub entry_bin: PathBuf,
    pub runtime_mode: String,
    pub systemd_limits: bool,
    pub key_path: PathBuf,
    pub cpus: u32,
    pub ram_gb: u32,
    pub mpi_ranks: u32,
    pub lease: Lease,
}

fn io_err(e: io::Error) -> String {
    e.to_string()
}
fn shadowed(prefix: &Path) -> bool {
    [
        "/tmp",
        "/work",
        "/upf",
        "/in",
        "/out",
        "/proc",
        "/dev",
        "/opt/calcum/calcum-entry",
    ]
    .iter()
    .any(|mount| prefix.starts_with(mount) || Path::new(mount).starts_with(prefix))
}

fn bwrap(opts: &RunOptions, env: &Path, entry: &Path, root: &Path) -> Result<Command, String> {
    if shadowed(env) {
        return Err("runtime prefix overlaps sandbox mounts".into());
    }
    let mut cmd = if opts.systemd_limits {
        let mut c = Command::new("systemd-run");
        c.args([
            "--user",
            "--scope",
            "-q",
            "-p",
            &format!("MemoryMax={}G", opts.ram_gb),
            "-p",
            &format!("CPUQuota={}%", u64::from(opts.cpus) * 100),
            "bwrap",
        ]);
        c
    } else {
        Command::new("bwrap")
    };
    cmd.args([
        "--unshare-net",
        "--unshare-pid",
        "--unshare-uts",
        "--die-with-parent",
        "--new-session",
        "--clearenv",
        "--ro-bind",
        "/usr",
        "/usr",
        "--ro-bind",
        "/lib",
        "/lib",
    ]);
    if Path::new("/lib64").exists() {
        cmd.args(["--ro-bind", "/lib64", "/lib64"]);
    }
    cmd.arg("--ro-bind")
        .arg(env)
        .arg(env)
        .arg("--ro-bind")
        .arg(entry)
        .arg("/opt/calcum/calcum-entry")
        .arg("--ro-bind")
        .arg(root.join("upf"))
        .arg("/upf")
        .arg("--ro-bind")
        .arg(root.join("in"))
        .arg("/in")
        .arg("--bind")
        .arg(root.join("out"))
        .arg("/out")
        .args([
            "--proc",
            "/proc",
            "--dev",
            "/dev",
            "--tmpfs",
            "/tmp",
            "--tmpfs",
            "/work",
            "--chdir",
            "/work",
            "--setenv",
            "PATH",
            &format!("{}/bin:/usr/bin:/bin", env.display()),
            "--setenv",
            "HOME",
            "/tmp",
            "--setenv",
            "TMPDIR",
            "/tmp",
            "--setenv",
            "USER",
            "calcum",
            "--",
            "/opt/calcum/calcum-entry",
        ]);
    Ok(cmd)
}

static CANCELLED: AtomicBool = AtomicBool::new(false);

extern "C" fn cancel(_: libc::c_int) {
    CANCELLED.store(true, Ordering::Relaxed);
}

struct SignalGuard(libc::c_int, libc::sigaction);

impl SignalGuard {
    fn install(signal: libc::c_int) -> Result<Self, String> {
        // SAFETY: both sigaction structs are initialized, and the handler has
        // the one-argument C ABI and performs only a lock-free atomic store.
        unsafe {
            let mut action: libc::sigaction = std::mem::zeroed();
            let mut old = std::mem::zeroed();
            action.sa_sigaction = cancel as *const () as libc::sighandler_t;
            action.sa_flags = libc::SA_RESTART;
            libc::sigemptyset(&mut action.sa_mask);
            if libc::sigaction(signal, &action, &mut old) != 0 {
                return Err(io_err(io::Error::last_os_error()));
            }
            Ok(Self(signal, old))
        }
    }
}

impl Drop for SignalGuard {
    fn drop(&mut self) {
        // SAFETY: restore the disposition returned by sigaction for this signal.
        unsafe { libc::sigaction(self.0, &self.1, std::ptr::null_mut()) };
    }
}

fn signal_group(pgid: i32, signal: i32) -> Result<(), String> {
    // SAFETY: pgid is the positive PID of our dedicated process group leader.
    if unsafe { libc::killpg(pgid, signal) } != 0 {
        let e = io::Error::last_os_error();
        if e.raw_os_error() != Some(libc::ESRCH) {
            return Err(io_err(e));
        }
    }
    Ok(())
}

fn reap_descendants() -> Result<(), String> {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        // bwrap --new-session moves its namespace init out of the launcher's
        // group. This single-job subreaper owns all remaining children.
        // SAFETY: waitpid accepts a null status pointer and -1 selects any child.
        let pid = unsafe { libc::waitpid(-1, std::ptr::null_mut(), libc::WNOHANG) };
        if pid > 0 {
            continue;
        }
        if pid < 0 {
            let e = io::Error::last_os_error();
            match e.raw_os_error() {
                Some(libc::ECHILD) => return Ok(()),
                Some(libc::EINTR) => continue,
                _ => return Err(io_err(e)),
            }
        }
        if Instant::now() >= deadline {
            return Err("solver descendants still active".into());
        }
        // MPI can start ranks in separate groups. Once their parent exits,
        // they are our children too. Never signal an unconfirmed PID.
        let children = format!("/proc/self/task/{}/children", std::process::id());
        if let Ok(pids) = fs::read_to_string(children) {
            for pid in pids
                .split_whitespace()
                .filter_map(|s| s.parse::<i32>().ok())
            {
                // SAFETY: only signal a live child. With a single waiter its
                // PID cannot be reused until we reap it, even if it exits now.
                if pid > 0
                    && unsafe { libc::waitpid(pid, std::ptr::null_mut(), libc::WNOHANG) } == 0
                {
                    unsafe { libc::kill(pid, libc::SIGKILL) };
                }
            }
        }
        thread::sleep(Duration::from_millis(10));
    }
}

// The CLI owns one job. Isolate both launchers and adopt orphaned MPI ranks
// rather than relying on a container's PID 1 to reap them.
fn run_child(cmd: &mut Command, timeout: Duration) -> Result<Option<Duration>, String> {
    CANCELLED.store(false, Ordering::Relaxed);
    let _term = SignalGuard::install(libc::SIGTERM)?;
    let _int = SignalGuard::install(libc::SIGINT)?;
    // SAFETY: prctl takes a boolean value for this Linux operation.
    if unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) } != 0 {
        return Err(io_err(io::Error::last_os_error()));
    }
    let mut child = cmd.process_group(0).spawn().map_err(io_err)?;
    let pgid = child.id() as i32;
    let start = Instant::now();
    let status = loop {
        if CANCELLED.load(Ordering::Relaxed) {
            signal_group(pgid, libc::SIGTERM)?;
            // Even if the leader exits, a rank may still be shutting down.
            thread::sleep(Duration::from_millis(300));
            break Ok(None);
        }
        match child.try_wait() {
            Ok(None) if start.elapsed() < timeout => thread::sleep(Duration::from_millis(50)),
            result => break result,
        }
    };
    // Also remove stragglers on ordinary exit, timeout or a wait error.
    signal_group(pgid, libc::SIGKILL)?;
    child.wait().map_err(io_err)?;
    reap_descendants()?;
    if CANCELLED.load(Ordering::Relaxed) {
        return Err("solver cancelled".into());
    }
    match status.map_err(io_err)? {
        None => Ok(Some(start.elapsed())),
        Some(s) if s.success() => Ok(None),
        Some(s) => Err(format!("launcher/entry failed: {s}")),
    }
}

fn reconstruct(
    job: &Job,
    mut ev: EvidenceBundle,
    files: &mut cas::Outputs,
    input: &[u8],
    timeout: Option<Duration>,
) -> Result<EvidenceBundle, String> {
    let submitted = files.remove(EVIDENCE_FILE);
    if timeout.is_some() {
        // An early kill may interrupt either input copy. Only attest the
        // known host manifest and complete, byte-identical input.
        files.insert("manifest.json".into(), job.manifest.clone());
        if files.get("pw.in").is_some_and(|v| v != input) {
            files.remove("pw.in");
        }
    } else if files.get("manifest.json") != Some(&job.manifest)
        || files.get("pw.in").map(Vec::as_slice) != Some(input)
    {
        return Err("sandbox manifest or pw.in mismatch".into());
    }
    for spec in ARTIFACT_SPECS {
        if let Some(data) = files.get(spec.filename) {
            ev.artifacts.push(artifact_descriptor(spec.filename, data)?);
        }
    }
    if let Some(elapsed) = timeout {
        ev.status = RunStatus::Timeout;
        ev.parser_version = "calcum-host-timeout-0.1.0".into();
        ev.invalid_reasons.push(InvalidReason {
            code: "wall_timeout".into(),
            field: "timeout_s".into(),
            threshold: Some(job.wu.resources.timeout_s.into()),
            observed: Some(elapsed.as_secs_f64()),
        });
        ev.failure_diagnostics = Some(FailureDiagnostics {
            last_scf_iter: None,
            exit_code: Some(137),
            stderr_tail_sha256: None,
        });
    } else {
        let mut report: EvidenceBundle = parse_json(&submitted.ok_or("missing entry evidence")?)?;
        validate_evidence_bundle(&report)?;
        let (code, tail) = report
            .failure_diagnostics
            .as_ref()
            .map_or((Some(0), None), |d| {
                (d.exit_code, d.stderr_tail_sha256.clone())
            });
        classify(
            job,
            &mut ev,
            code,
            tail,
            files.get("pw.out").ok_or("missing stdout")?,
            files.get("data-file-schema.xml").map(Vec::as_slice),
        )?;
        report.created_at.clone_from(&ev.created_at);
        if report != ev {
            return Err("entry evidence disagrees with host reconstruction".into());
        }
    }
    validate_evidence_bundle(&ev)?;
    Ok(ev)
}

pub fn run_sandbox(opts: &RunOptions) -> Result<(String, PathBuf), String> {
    let mode = opts.lease.mode()?;
    let job = Job::load(&opts.protocol_path, &opts.workunit_path)?;
    let timeout = job.wu.resources.timeout_s;
    if !(1..=86400).contains(&timeout) || opts.mpi_ranks == 0 || opts.mpi_ranks > opts.cpus {
        return Err("job exceeds local timeout or CPU policy".into());
    }
    let (direct, profile, label) = match opts.runtime_mode.as_str() {
        "bwrap" => (false, WorkerProfile::LinuxBwrap, "linux_bwrap"),
        "direct" => (true, WorkerProfile::ColabEphemeral, "colab_ephemeral"),
        _ => return Err("expected bwrap or direct runtime".into()),
    };
    let kp = match mode {
        ExecutionMode::HubAssigned => key::load_existing_key(&opts.key_path),
        ExecutionMode::Local => key::load_or_create_local_key(&opts.key_path),
    }
    .map_err(|e| format!("signing key: {e}"))?;
    let worker_id = kp.public_key().worker_id().map_err(|e| format!("{e:?}"))?;
    let env = opts.env_dir.canonicalize().map_err(io_err)?;
    if env.to_str().is_none_or(|s| s.contains(':')) {
        return Err("invalid runtime prefix".into());
    }
    let (lock, digest) =
        runtime::verify_runtime(&env, &opts.lock_path, opts.runtime_receipt.as_deref())?;
    if !job
        .protocol
        .allowed_runtime_classes
        .contains(&lock.runtime_class)
    {
        return Err("runtime class not allowed".into());
    }
    let entry = opts.entry_bin.canonicalize().map_err(io_err)?;
    let guard = runtime::private_dir(&std::env::temp_dir())?;
    let root = guard.path().canonicalize().map_err(io_err)?;
    for name in ["work", "in", "out", "upf"] {
        fs::create_dir(root.join(name)).map_err(io_err)?;
    }
    let headers = job.upfs(&opts.upf_dir, Some(&root.join("upf")))?;
    write_new(&root.join("in/protocol.json"), &job.protocol_bytes)?;
    write_new(&root.join("in/workunit.json"), &job.manifest)?;
    let visible = if direct {
        root.as_path()
    } else {
        Path::new("/")
    };
    let work = visible.join("work");
    let upf = visible.join("upf");
    let input = generate_pw_in_with_dirs(
        &job.protocol,
        &job.wu,
        work.to_str().ok_or("work path")?,
        upf.to_str().ok_or("UPF path")?,
    )
    .map_err(|e| format!("{e:?}"))?;
    let mut cmd = if direct {
        let mut c = Command::new(&entry);
        c.env_clear()
            .env("PATH", format!("{}/bin:/usr/bin:/bin", env.display()))
            .env("HOME", &work)
            .env("TMPDIR", &work)
            .env("USER", "calcum")
            .current_dir(&work);
        c
    } else {
        bwrap(opts, &env, &entry, &root)?
    };
    cmd.arg("--env-dir")
        .arg(&env)
        .arg("--protocol")
        .arg(visible.join("in/protocol.json"))
        .arg("--workunit")
        .arg(visible.join("in/workunit.json"))
        .arg("--workunit-id")
        .arg(&job.wid)
        .arg("--upf-dir")
        .arg(upf)
        .arg("--work-dir")
        .arg(work)
        .arg("--out-dir")
        .arg(visible.join("out"))
        .arg("--runtime-class")
        .arg(&lock.runtime_class)
        .arg("--runtime-digest")
        .arg(&digest)
        .arg("--worker-profile")
        .arg(label)
        .arg("--mpi-ranks")
        .arg(opts.mpi_ranks.to_string());
    let elapsed = run_child(&mut cmd, Duration::from_secs(timeout.into()))?;
    let mut files = cas::ingest_out_dir_safe(&root.join("out"))?;
    let base = envelope(&job, profile, lock.runtime_class, digest, headers)?;
    let mut evidence = reconstruct(&job, base, &mut files, input.as_bytes(), elapsed)?;
    evidence.worker_id = worker_id;
    opts.lease.apply(&mut evidence)?;
    let unsigned = unsigned_evidence_jcs(&evidence).map_err(|e| e.to_string())?;
    evidence.signature = Some(kp.sign(&unsigned).map_err(|e| format!("sign: {e:?}"))?);
    let signed = to_jcs_bytes(&evidence).map_err(|e| e.to_string())?;
    if signed.len() as u64 > MAX_JSON
        || evidence.artifacts.iter().map(|a| a.size_bytes).sum::<u64>() + signed.len() as u64
            > MAX_AGGREGATE_OUT_BYTES
    {
        return Err("oversized signed evidence".into());
    }
    for bytes in files.values() {
        cas::put_cas_bytes(&opts.cas_dir, bytes)?;
    }
    let sha = cas::put_cas_bytes(&opts.cas_dir, &signed)?;
    let path = cas::cas_path_for(&opts.cas_dir, &sha)?;
    Ok((sha, path))
}

#[cfg(test)]
mod tests {
    use super::*;
    use calcum_core::jcs::{sha256_jcs, sha256_prefixed};

    // The single-job subreaper must not compete with another test for children.
    static LAUNCHER: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn reconstruct_failure_and_timeout_and_bind_lease() {
        let tmp = tempfile::tempdir().unwrap();
        let pp = tmp.path().join("protocol");
        let wp = tmp.path().join("workunit");
        let mut p: serde_json::Value =
            parse_json(include_bytes!("../../core/tests/data/protocol.json")).unwrap();
        let mut wu: WorkUnitSpec =
            parse_json(include_bytes!("../../core/tests/data/workunit.json")).unwrap();
        let fields = p.as_object_mut().unwrap();
        fields.remove("smearing");
        fields.remove("degauss_ry");
        p["occupations"] = "fixed".into();
        p["energy_definition"] = "qe_etot_fixed_occ".into();
        write_new(&pp, &to_jcs_bytes(&p).unwrap()).unwrap();
        write_new(&wp, &to_jcs_bytes(&wu).unwrap()).unwrap();
        assert!(Job::load(&pp, &wp).is_err());
        wu.protocol_id = sha256_jcs(&p).unwrap();
        wu.structure.sites[0].frac[0] = -0.0;
        fs::write(&wp, serde_json::to_vec(&wu).unwrap()).unwrap();
        let job = Job::load(&pp, &wp).unwrap();
        assert!(job.wu.structure.sites[0].frac[0].is_sign_positive());
        assert_eq!(sha256_prefixed(&job.protocol_bytes), wu.protocol_id);
        let base = || {
            envelope(
                &job,
                WorkerProfile::LinuxBwrap,
                "conda_qe72_x86_64".into(),
                sha256_prefixed(b"lock"),
                vec![],
            )
            .unwrap()
        };
        let mut files = cas::Outputs::new();
        let mut ev = reconstruct(
            &job,
            base(),
            &mut files,
            b"input",
            Some(Duration::from_secs(2)),
        )
        .unwrap();
        assert_eq!(ev.status, RunStatus::Timeout);
        assert_eq!(ev.artifacts[0].sha256, job.wid);
        let lease = Lease {
            execution_mode: "hub_assigned".into(),
            assignment_id: Some("82291a15-4f90-4273-b6bd-64f0ccc52db0".into()),
            expires_at: Some("2027-01-01T00:00:00.123400+01:00".into()),
        };
        lease.apply(&mut ev).unwrap();
        assert_eq!(ev.execution_mode, ExecutionMode::HubAssigned);
        assert_eq!(ev.assignment_id, lease.assignment_id);
        assert_eq!(ev.expires_at, lease.expires_at);
        assert!(ev.claim_revision_id.is_none());
        validate_evidence_bundle(&ev).unwrap();
        ev.claim_revision_id = Some(sha256_prefixed(b"revision"));
        assert!(validate_evidence_bundle(&ev).is_err());
        ev.claim_revision_id = None;
        ev.expires_at = None;
        assert!(validate_evidence_bundle(&ev).is_err());
        let mut report = base();
        files.insert("pw.in".into(), b"input".to_vec());
        files.insert(
            "pw.out".into(),
            b"convergence NOT achieved after  3 iterations".to_vec(),
        );
        for s in ARTIFACT_SPECS {
            if let Some(b) = files.get(s.filename) {
                report
                    .artifacts
                    .push(artifact_descriptor(s.filename, b).unwrap());
            }
        }
        classify(&job, &mut report, Some(2), None, &files["pw.out"], None).unwrap();
        files.insert(EVIDENCE_FILE.into(), to_jcs_bytes(&report).unwrap());
        let mut failed = reconstruct(&job, base(), &mut files, b"input", None).unwrap();
        lease.apply(&mut failed).unwrap();
        assert_eq!(failed.status, RunStatus::FailedConvergence);
        assert_eq!(failed.expires_at, lease.expires_at);
        report.runtime_class = "forged".into();
        files.insert(EVIDENCE_FILE.into(), to_jcs_bytes(&report).unwrap());
        assert!(reconstruct(&job, base(), &mut files, b"input", None).is_err());
        files.insert(EVIDENCE_FILE.into(), to_jcs_bytes(&report).unwrap());
        assert!(reconstruct(&job, base(), &mut files, b"different", None).is_err());
    }
    #[test]
    fn launcher_exit_and_direct_group_timeout() {
        let _guard = LAUNCHER.lock().unwrap();
        assert!(run_child(&mut Command::new("/usr/bin/false"), Duration::from_secs(2)).is_err());
        let mut cmd = Command::new("/usr/bin/sleep");
        cmd.arg("10");
        assert!(
            run_child(&mut cmd, Duration::from_millis(50))
                .unwrap()
                .is_some()
        );
        assert!(shadowed(Path::new("/tmp/qe")) && shadowed(Path::new("/work/qe")));
        assert!(!shadowed(Path::new("/home/user/qe")));
    }

    #[test]
    fn cancellation_reaps_launcher_and_stubborn_rank() {
        let _guard = LAUNCHER.lock().unwrap();
        // Isolate process-wide handlers from the parallel test harness. The
        // launcher signals its parent only after its TERM-ignoring rank exists.
        if let Ok(signal) = std::env::var("CALCUM_TEST_CANCEL") {
            let mut cmd = Command::new("/bin/sh");
            cmd.arg("-c").arg(
                r#"trap '' TERM
                   sleep 15 &
                   rank=$!
                   setsid /bin/sh -c 'echo $$ > detached; exec sleep 15' &
                   while [ ! -s detached ]; do sleep 0.01; done
                   echo "$$ $rank $!" > pids
                   trap 'touch terminated; exit 0' TERM
                   kill -s "$CALCUM_TEST_CANCEL" "$PPID"
                   wait"#,
            );
            assert!(matches!(signal.as_str(), "TERM" | "INT"));
            let err = run_child(&mut cmd, Duration::from_secs(5)).unwrap_err();
            assert_eq!(err, "solver cancelled");
            return;
        }
        for signal in ["TERM", "INT"] {
            let dir = tempfile::tempdir().unwrap();
            let result = Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "sandbox::tests::cancellation_reaps_launcher_and_stubborn_rank",
                ])
                .current_dir(dir.path())
                .env("CALCUM_TEST_CANCEL", signal)
                .output()
                .unwrap();
            assert!(result.status.success(), "{result:?}");
            assert!(dir.path().join("terminated").exists());
            let pids = fs::read_to_string(dir.path().join("pids")).unwrap();
            for pid in pids.split_whitespace() {
                // SAFETY: signal 0 checks for surviving processes, including zombies.
                assert_eq!(unsafe { libc::kill(pid.parse().unwrap(), 0) }, -1);
                assert_eq!(io::Error::last_os_error().raw_os_error(), Some(libc::ESRCH));
            }
        }
    }
}

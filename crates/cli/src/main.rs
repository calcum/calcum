mod cas;
mod key;
mod runtime;
mod sandbox;
mod verify;

use std::path::PathBuf;
use std::process::ExitCode;

use calcum_core::jcs::sha256_jcs;
use calcum_core::qe_pw::{generate_pw_in, parse_qe_scf};
use calcum_core::types::{MAX_SINGLE_ARTIFACT_BYTES, WorkUnitSpec};
use calcum_entry::{Job, read_bounded, read_json};
use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(
    name = "calcum",
    version,
    about = "Calcum first-principles scientific verification CLI"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Load or create the run identity and print its public key
    Keygen {
        #[arg(long)]
        key_file: Option<PathBuf>,
    },
    /// Compute canonical RFC 8785 JCS SHA-256 content hash of a JSON manifest
    Hash { path: PathBuf },
    /// Validate a protocol + workunit JSON pair against Calcum v0.4 invariants
    Validate {
        #[arg(long)]
        protocol: PathBuf,
        #[arg(long)]
        workunit: PathBuf,
    },
    /// Generate deterministic Quantum ESPRESSO 7.2 pw.in from protocol + workunit JSON
    GenInput {
        #[arg(long)]
        protocol: PathBuf,
        #[arg(long)]
        workunit: PathBuf,
    },
    /// Parse QE 7.2 data-file-schema.xml (Hartree) + pw.out (Ry) and cross-check
    ParseQe {
        #[arg(long)]
        workunit: PathBuf,
        #[arg(long)]
        xml: PathBuf,
        #[arg(long)]
        stdout: PathBuf,
    },
    /// Install a SHA-256-locked conda-forge solver environment using verified micromamba
    InstallRuntime {
        #[arg(long)]
        lock: PathBuf,
        /// Independently trusted sha256:<hex> of the exact lock file
        #[arg(long)]
        lock_sha256: String,
        /// Atomically publish a shared receipt here instead of in the private cache
        #[arg(long, value_name = "PATH")]
        runtime_receipt: Option<PathBuf>,
        #[arg(long)]
        env_dir: Option<PathBuf>,
        #[arg(long)]
        micromamba: Option<PathBuf>,
    },
    /// Run a qe-pw scf workunit inside bubblewrap (bwrap) and store signed evidence into local CAS
    Run {
        #[command(flatten)]
        lease: Box<sandbox::Lease>,
        #[arg(long)]
        protocol: PathBuf,
        #[arg(long)]
        workunit: PathBuf,
        #[arg(long)]
        upf_dir: PathBuf,
        #[arg(long)]
        lock: PathBuf,
        /// Read the trusted install receipt here instead of in the private cache
        #[arg(long, value_name = "PATH")]
        runtime_receipt: Option<PathBuf>,
        #[arg(long)]
        env_dir: Option<PathBuf>,
        #[arg(long)]
        entry_bin: Option<PathBuf>,
        #[arg(long, default_value = "./local_cas")]
        cas_dir: PathBuf,
        #[arg(long, default_value = "bwrap")]
        runtime: String,
        #[arg(long, default_value_t = false)]
        systemd_limits: bool,
        /// Signing key (must already exist for hub_assigned runs)
        #[arg(long)]
        key_file: Option<PathBuf>,
        #[arg(long, default_value_t = 4)]
        cpus: u32,
        #[arg(long, default_value_t = 8)]
        ram_gb: u32,
        #[arg(long, default_value_t = 4)]
        mpi_ranks: u32,
    },
    /// Compare two or three evidence.json files under SPEC.md Section 8 drift rules
    Compare {
        #[command(flatten)]
        trust: verify::Trust,
        files: Vec<PathBuf>,
    },
    /// Evaluate claim.json against evidence bundles mapped as alias=path.json
    Verify {
        #[command(flatten)]
        trust: verify::Trust,
        #[arg(long)]
        claim: PathBuf,
        #[arg(long = "evidence")]
        evidence_pairs: Vec<String>,
    },
}

fn cache_root() -> PathBuf {
    let home = std::env::var("HOME").unwrap_or_else(|_| String::from("."));
    PathBuf::from(home).join(".cache").join("calcum")
}

fn default_key_path() -> PathBuf {
    let home = std::env::var("HOME").unwrap_or_else(|_| String::from("."));
    PathBuf::from(home)
        .join(".config")
        .join("calcum")
        .join("local.key")
}

fn default_entry_bin() -> PathBuf {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let sibling = dir.join("calcum-entry");
            if sibling.exists() {
                return sibling;
            }
        }
    }
    PathBuf::from("/usr/bin/calcum-entry")
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("error: {msg}");
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> Result<(), String> {
    match cli.command {
        Commands::Keygen { key_file } => {
            let kp = key::load_or_create_local_key(&key_file.unwrap_or_else(default_key_path))?;
            let pk = kp.public_key();
            println!(
                "public_key: {}",
                serde_json::to_string(&pk).map_err(|e| e.to_string())?
            );
            println!(
                "worker_id: {}",
                pk.worker_id().map_err(|e| format!("{e:?}"))?
            );
            println!("key_alg: {}", pk.key_alg);
            println!(
                "fingerprint: {}",
                pk.sha256_fingerprint().map_err(|e| format!("{e:?}"))?
            );
            Ok(())
        }
        Commands::Hash { path } => {
            let val: serde_json::Value = read_json(&path)?;
            let hash = sha256_jcs(&val).map_err(|e| format!("jcs: {e:?}"))?;
            println!("{hash}");
            Ok(())
        }
        Commands::Validate { protocol, workunit } => {
            let job = Job::load(&protocol, &workunit)?;
            println!(
                "OK protocol_id={} workunit_id={}",
                job.wu.protocol_id, job.wid
            );
            Ok(())
        }
        Commands::GenInput { protocol, workunit } => {
            let job = Job::load(&protocol, &workunit)?;
            let pw_in = generate_pw_in(&job.protocol, &job.wu).map_err(|e| format!("{e:?}"))?;
            print!("{pw_in}");
            Ok(())
        }
        Commands::ParseQe {
            workunit,
            xml,
            stdout,
        } => {
            let wu: WorkUnitSpec = read_json(&workunit)?;
            let xml_s = String::from_utf8(read_bounded(&xml, MAX_SINGLE_ARTIFACT_BYTES)?)
                .map_err(|e| e.to_string())?;
            let out_s = String::from_utf8(read_bounded(&stdout, MAX_SINGLE_ARTIFACT_BYTES)?)
                .map_err(|e| e.to_string())?;
            let obs = parse_qe_scf(&xml_s, &out_s, &wu).map_err(|e| format!("{e:?}"))?;
            println!("{}", serde_json::to_string_pretty(&obs).unwrap());
            Ok(())
        }
        Commands::InstallRuntime {
            lock,
            lock_sha256,
            runtime_receipt,
            env_dir,
            micromamba,
        } => {
            let target_env = env_dir.unwrap_or_else(|| cache_root().join("envs").join("qe-7.2"));
            let mm = micromamba.unwrap_or_else(|| cache_root().join("bin").join("micromamba"));
            let lock_sha = runtime::install_runtime(
                &lock,
                &lock_sha256,
                &target_env,
                &mm,
                runtime_receipt.as_deref(),
            )?;
            println!("installed_env: {}", target_env.display());
            println!("runtime_digest: {lock_sha}");
            Ok(())
        }
        Commands::Run {
            lease,
            protocol,
            workunit,
            upf_dir,
            lock,
            runtime_receipt,
            env_dir,
            entry_bin,
            cas_dir,
            runtime,
            systemd_limits,
            key_file,
            cpus,
            ram_gb,
            mpi_ranks,
        } => {
            let opts = sandbox::RunOptions {
                lease: *lease,
                protocol_path: protocol,
                workunit_path: workunit,
                upf_dir,
                cas_dir,
                env_dir: env_dir.unwrap_or_else(|| cache_root().join("envs").join("qe-7.2")),
                lock_path: lock,
                runtime_receipt,
                entry_bin: entry_bin.unwrap_or_else(default_entry_bin),
                runtime_mode: runtime,
                systemd_limits,
                key_path: key_file.unwrap_or_else(default_key_path),
                cpus,
                ram_gb,
                mpi_ranks,
            };
            let (sha, path) = sandbox::run_sandbox(&opts)?;
            println!("evidence_cas_sha256: {sha}");
            println!("evidence_cas_path: {}", path.display());
            Ok(())
        }
        Commands::Compare { trust, files } => verify::compare(trust, files),
        Commands::Verify {
            trust,
            claim,
            evidence_pairs,
        } => verify::verify(trust, &claim, evidence_pairs),
    }
}

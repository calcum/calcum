mod cas;
mod sandbox;

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

use calcum_core::ast::evaluate_claim;
use calcum_core::compare::{compare_scf_pair, settle_quorum, QuorumVerdict};
use calcum_core::crypto::HybridKeypair;
use calcum_core::jcs::sha256_jcs;
use calcum_core::qe_pw::{generate_pw_in, parse_qe_scf, validate_qe_scf};
use calcum_core::types::{ClaimSpec, EvidenceBundle, ProtocolSpec, WorkUnitSpec};
use clap::{Parser, Subcommand};
use rand::RngCore;

#[derive(Parser)]
#[command(name = "calcum", version, about = "Calcum first-principles scientific verification CLI")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Generate a new hybrid Ed25519 + ML-DSA-65 public identity and print its worker_id
    Keygen,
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
        #[arg(long)]
        env_dir: Option<PathBuf>,
        #[arg(long)]
        micromamba: Option<PathBuf>,
    },
    /// Run a qe-pw scf workunit inside bubblewrap (bwrap) and store signed evidence into local CAS
    Run {
        #[arg(long)]
        protocol: PathBuf,
        #[arg(long)]
        workunit: PathBuf,
        #[arg(long)]
        upf_dir: PathBuf,
        #[arg(long)]
        lock: PathBuf,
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
    Compare { files: Vec<PathBuf> },
    /// Evaluate claim.json against evidence bundles mapped as alias=path.json
    Verify {
        #[arg(long)]
        claim: PathBuf,
        #[arg(long = "evidence")]
        evidence_pairs: Vec<String>,
    },
}

fn read_json<T: serde::de::DeserializeOwned>(path: &PathBuf) -> Result<T, String> {
    let text = fs::read_to_string(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    serde_json::from_str(&text).map_err(|e| format!("parse {}: {e}", path.display()))
}

fn cache_root() -> PathBuf {
    let home = std::env::var("HOME").unwrap_or_else(|_| String::from("."));
    PathBuf::from(home).join(".cache").join("calcum")
}

fn default_key_path() -> PathBuf {
    let home = std::env::var("HOME").unwrap_or_else(|_| String::from("."));
    PathBuf::from(home).join(".config").join("calcum").join("local.key")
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
        Commands::Keygen => {
            let mut ed_seed = [0u8; 32];
            let mut pq_seed = [0u8; 32];
            rand::thread_rng().fill_bytes(&mut ed_seed);
            rand::thread_rng().fill_bytes(&mut pq_seed);
            let kp = HybridKeypair::from_seeds(ed_seed, pq_seed);
            let pk = kp.public_key();
            println!("worker_id: {}", pk.worker_id().map_err(|e| format!("{e:?}"))?);
            println!("key_alg: {}", pk.key_alg);
            println!("fingerprint: {}", pk.sha256_fingerprint().map_err(|e| format!("{e:?}"))?);
            Ok(())
        }
        Commands::Hash { path } => {
            let val: serde_json::Value = read_json(&path)?;
            let hash = sha256_jcs(&val).map_err(|e| format!("jcs: {e:?}"))?;
            println!("{hash}");
            Ok(())
        }
        Commands::Validate { protocol, workunit } => {
            let p: ProtocolSpec = read_json(&protocol)?;
            let wu: WorkUnitSpec = read_json(&workunit)?;
            validate_qe_scf(&p, &wu).map_err(|e| format!("{e:?}"))?;
            println!("OK protocol_id={} workunit_id={}", sha256_jcs(&p).unwrap(), sha256_jcs(&wu).unwrap());
            Ok(())
        }
        Commands::GenInput { protocol, workunit } => {
            let p: ProtocolSpec = read_json(&protocol)?;
            let wu: WorkUnitSpec = read_json(&workunit)?;
            let pw_in = generate_pw_in(&p, &wu).map_err(|e| format!("{e:?}"))?;
            print!("{pw_in}");
            Ok(())
        }
        Commands::ParseQe { workunit, xml, stdout } => {
            let wu: WorkUnitSpec = read_json(&workunit)?;
            let xml_s = fs::read_to_string(&xml).map_err(|e| format!("read xml: {e}"))?;
            let out_s = fs::read_to_string(&stdout).map_err(|e| format!("read stdout: {e}"))?;
            let obs = parse_qe_scf(&xml_s, &out_s, &wu).map_err(|e| format!("{e:?}"))?;
            println!("{}", serde_json::to_string_pretty(&obs).unwrap());
            Ok(())
        }
        Commands::InstallRuntime { lock, env_dir, micromamba } => {
            let target_env = env_dir.unwrap_or_else(|| cache_root().join("envs").join("qe-7.2"));
            let mm = micromamba.unwrap_or_else(|| cache_root().join("bin").join("micromamba"));
            let lock_sha = sandbox::install_runtime(&lock, &target_env, &mm)?;
            println!("installed_env: {}", target_env.display());
            println!("runtime_digest: {lock_sha}");
            Ok(())
        }
        Commands::Run {
            protocol,
            workunit,
            upf_dir,
            lock,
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
                protocol_path: protocol,
                workunit_path: workunit,
                upf_dir,
                cas_dir,
                env_dir: env_dir.unwrap_or_else(|| cache_root().join("envs").join("qe-7.2")),
                lock_path: lock,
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
        Commands::Compare { files } => {
            if files.len() == 2 {
                let a: EvidenceBundle = read_json(&files[0])?;
                let b: EvidenceBundle = read_json(&files[1])?;
                let cmp = compare_scf_pair(&files[0].display().to_string(), &a, &files[1].display().to_string(), &b);
                println!("{}", serde_json::to_string_pretty(&cmp).unwrap());
                if cmp.passed { Ok(()) } else { Err(String::from("pair drift check failed")) }
            } else if files.len() == 3 {
                let mut items = Vec::new();
                for f in &files {
                    let b: EvidenceBundle = read_json(f)?;
                    items.push((f.display().to_string(), b));
                }
                let res = settle_quorum(&items);
                println!("{}", serde_json::to_string_pretty(&res).unwrap());
                if res.verdict == QuorumVerdict::ReplicatedAlpha { Ok(()) } else { Err(res.note) }
            } else {
                Err(String::from("compare requires 2 or 3 evidence.json files"))
            }
        }
        Commands::Verify { claim, evidence_pairs } => {
            let claim_spec: ClaimSpec = read_json(&claim)?;
            let mut map: BTreeMap<String, Vec<(String, EvidenceBundle)>> = BTreeMap::new();
            for pair in evidence_pairs {
                let (alias, path_str) = pair
                    .split_once('=')
                    .ok_or_else(|| format!("expected --evidence alias=path.json, got {pair}"))?;
                let p = PathBuf::from(path_str);
                let b: EvidenceBundle = read_json(&p)?;
                map.entry(alias.to_string()).or_default().push((path_str.to_string(), b));
            }
            let rec = evaluate_claim(&claim_spec, &map);
            println!("{}", serde_json::to_string_pretty(&rec).unwrap());
            if rec.overall_state == "replicated_alpha" {
                Ok(())
            } else {
                Err(format!("claim verification state: {}", rec.overall_state))
            }
        }
    }
}

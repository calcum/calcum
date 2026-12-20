use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

use calcum_core::crypto::HybridKeypair;
use calcum_core::jcs::sha256_jcs;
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
    Hash {
        /// Path to canonical JSON file
        path: PathBuf,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Commands::Keygen => {
            let mut ed_seed = [0u8; 32];
            let mut pq_seed = [0u8; 32];
            rand::thread_rng().fill_bytes(&mut ed_seed);
            rand::thread_rng().fill_bytes(&mut pq_seed);
            let kp = HybridKeypair::from_seeds(ed_seed, pq_seed);
            let pk = kp.public_key();
            let worker_id = pk.worker_id().expect("fingerprint");
            println!("worker_id: {worker_id}");
            println!("key_alg: {}", pk.key_alg);
            println!("fingerprint: {}", pk.sha256_fingerprint().expect("fingerprint"));
            ExitCode::SUCCESS
        }
        Commands::Hash { path } => match fs::read_to_string(&path) {
            Ok(text) => match serde_json::from_str::<serde_json::Value>(&text) {
                Ok(val) => match sha256_jcs(&val) {
                    Ok(hash) => {
                        println!("{hash}");
                        ExitCode::SUCCESS
                    }
                    Err(err) => {
                        eprintln!("jcs error: {err:?}");
                        ExitCode::FAILURE
                    }
                },
                Err(err) => {
                    eprintln!("json parse error: {err}");
                    ExitCode::FAILURE
                }
            },
            Err(err) => {
                eprintln!("read error: {err}");
                ExitCode::FAILURE
            }
        },
    }
}

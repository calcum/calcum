# Calcum Master Plan (v0.3)

**Calcum** (`calcum.org`, `calcum.eu`, `calcum.net`, `calcum.at`, CLI `calcum`, `github.com/calcum`) is our open, Rust-first platform for first-principles scientific research and distributed verification.
This document plans the product model, Rust and chaOS architecture, worker profiles, engine roadmap, repository layout, and risks.
Normative schemas and security contracts live in [SPEC.md](SPEC.md) (v0.4), [DESIGN_HUB.md](DESIGN_HUB.md) (v0.3), [DESIGN_WORKERS.md](DESIGN_WORKERS.md) (v0.3), [DESIGN_AUTH_AND_STORAGE.md](DESIGN_AUTH_AND_STORAGE.md) (v0.1), and [MILESTONE1.md](MILESTONE1.md) (v0.3).

## 1. The 7-Stage First-Principles Research Process

The platform turns the workflow proven in the `superconductor` preprint into a repeatable loop for humans and AI agents:

1. **Stage 1 (Ledger and lit check):** Search settled public claims, `negative_evidence`, and failed convergence records before spending compute.
2. **Stage 2 (Hypothesis and controls):** Write `claim.json` with typed assertions, relevant calibration controls, and explicit falsification criteria.
3. **Stage 3 (Tier 0 pre-screen):** Run cheap syntax, stoichiometry, symmetry (`moyo`), and optional pinned `mace-relax` checks asynchronously.
4. **Stage 4 (Pinned solver runs):** Execute primary jobs and controls inside pinned runtimes with curated UPFs and zero hidden inputs.
5. **Stage 5 (Independent replication):** Two distinct allowlisted operators run each job and pass deterministic drift comparison.
6. **Stage 6 (Cross-vendor hostile audit):** Trusted server-side runners invoke at least two distinct LLM vendors over raw `evidence.json`, `pw.in`, and live DOIs.
7. **Stage 7 (Public ledger and counter-claims):** Publish settled artifacts on `protocol_id` category boards open to counter-claims.

## 2. Rust-First Stack and Agent Architecture

One Rust workspace shares a `no_std + alloc` crate (`crates/core`) across four targets so schema, JCS hashing, XML parsing, AST evaluation, and drift comparison share one canonical implementation:

1. **Local CLI (`crates/cli`):** safe YAML-to-JSON ingestion, JSON Schema 2020-12 edge check, local CAS, rootless `podman` execution, `compare`, and `verify`.
2. **Volunteer daemons (`worker-oci`, `worker-colab`):** static Rust binaries with zero Python dependency on volunteer hosts.
3. **Hub coordinator (`crates/hub`):** `axum` + PostgreSQL 16 (canonical JCS `BYTEA` + search `JSONB`) + S3 CAS + bare Git Smart HTTP with async Science CI.
4. **chaOS unikernel (`worker-chaos` + `broker-chaos`):** Ring-0 `x86_64-unknown-none` PVH ELF behind a trusted Linux host broker on `proxcluster01` (keeps TLS and Ed25519 keys outside the untrusted VM).

Users bring their own AI agents (`Claude Code`, `Hermes`, `Kimi`, `Codex`, `Antigravity`, `OpenClaw`) via one Rust `mcp` server (Milestone 2) and a plain `SKILL.md` guide.
Python stays strictly inside OCI images for Python-native engines (`mace-relax`, `pyscf`) only.

## 3. Three Worker Profiles

| Profile | Isolation and runtime | Supported engines | Trust class and pairing rule |
|---|---|---|---|
| `linux_oci` | Rootless `podman`, `--network=none`, seccomp, cgroups v2, host `openat` `/out` ingestion | `qe-pw`, `hull-lp`, `mace-relax`, `lean4`, `pyscf` | `allowlisted_oci`. Primary worker on Linux hosts and Proxmox Linux VMs. |
| `colab_ephemeral` | Ephemeral Colab VM, locked `conda-lock` `qe=7.2` (`runtime_class: colab_conda_qe72`) | `qe-pw` (Tier 1), `mace-relax` | `ephemeral_colab`. For `qe-pw`, must pair with one `linux_oci` worker for replication. |
| `chaos_unikernel` | chaOS Ring-0 PVH ELF on `proxcluster01` behind `broker-chaos` (target ~60 ms boot, KVM isolation) | Pure-Rust `no_std` solvers (`hull-lp`, `flex-bilayer`) and untrusted JSON/AST/drift anchor | `hardware_isolated_anchor`. Never runs Fortran/Python and never counts as a second `qe-pw` vote. |

## 4. Cold-Start, Credibility, and Anti-Slop Governance

1. **Single-player value first.** Milestone 1 ships an offline Rust CLI (`qe-pw` `scf` only) with local CAS and two-machine drift comparison. External Zenodo export is deferred.
2. **Speedrun-style paper audits.** Anyone can transcribe a published DOI or arXiv paper into a `paper_audit` using neutral states (`not_assessable_missing_inputs`, `reproduced_under_protocol`, `not_reproduced_under_protocol`) with source spans and an appeal path.
3. **Global shared reference cache.** Common settled public phases (`NiO`, `BaF2`, `La2O3`, `O2`) deduplicate across projects under the same `protocol_id` (strictly excluding private projects and hidden canaries).
4. **Four gates for the public feed.** Curated protocols, relevant controls, 2-operator replication (`replicated_alpha`), and zero-`MAJOR` trusted cross-vendor audits.

## 5. Multi-Domain Engine Roadmap

| Milestone | Engines and deliverables | Target runtime profiles |
|---|---|---|
| Milestone 1 (7 to 10 days) | `qe-pw` (`scf` only), `crates/core` (`no_std` typecheck), `crates/cli`, JCS, local CAS, Podman `qe-7.2`, two-machine same-digest test | `linux_oci` |
| Milestone 2 (2 to 3 weeks) | `hull-lp` (full schema + certifying `no_std` simplex), versioned BVS registry, `qe-pw` (`relax`/`vc-relax` + chained `scf`), pinned `mace-relax`, `calcum render`, Rust `mcp` | `linux_oci` |
| Milestone 3 (3 to 4 weeks) | Rust `hub` (Postgres, S3 CAS, async Git Science CI, `3.0x` balanced `vCU` ledger), `worker-oci`, `worker-colab`, `chaos_unikernel` + `broker-chaos` (`hull-lp`, `flex-bilayer`, anchor), private canaries | `linux_oci`, `colab_ephemeral`, `chaos_unikernel` |
| Milestone 4 (later) | Web forensics UI, trusted cross-vendor `audit` runners, adjudications, `qe-projwfc`, `qe-ph`, `lean4`, `pyscf`, `lammps`, `openfoam`, GPU isolation research | All profiles |

## 6. Multi-Repo Architecture (No Monorepo)

Calcum splits across five focused Git repositories (plus user research repos hosted on the hub) so heavy QE container builds, curated physics data, volunteer daemons, and hub ops never block each other.

```mermaid
flowchart TD
    R1["calcum (MIT OR Apache-2.0): core no_std, cli, schemas"] --> R2["calcum-runtimes (MIT OR Apache-2.0): qe-7.2 and mace OCI, Colab"]
    R1 --> R4["calcum-workers (MIT OR Apache-2.0): oci, colab, chaos, broker"]
    R1 --> R5["calcum-hub (AGPL-3.0-only): axum, Postgres, CAS, Git CI, UI"]
    R3["calcum-registry (CC-BY-4.0): UPF registry, protocols, fixtures"] --> R2
    R3 --> R4
    R3 --> R5
```

| Repository | Scope and contents | Why separate | Created in |
|---|---|---|---|
| `calcum` | `crates/core` (`no_std + alloc`), `crates/solvers` (M2), `crates/cli`, `crates/mcp` (M2), `schemas/`, `SPEC.md`, `PLAN.md`, golden tests | Keeps JCS, schemas, parser, and CLI lockstep-versioned. Small fast CI, publishes `calcum-core` by semver. | Milestone 1 |
| `calcum-runtimes` | `containers/qe-7.2/`, `containers/mace/`, `colab/worker_bootstrap.sh`, `seccomp/`, signed `containers.lock.json` | Isolates 20 to 40 min Fortran/MPI and PyTorch OCI builds on `git04` CI from Rust and hub commits. | Milestone 1 |
| `calcum-registry` | Signed `upf_registry.json`, official category `protocols/`, `bvs_params/` (M2), `fixtures/lbnof_v2/` + `oracle.json` + golden XML/stdout | Lets scientists curate UPFs, protocols, and large raw parser fixtures without touching Rust or bloating the CLI repo. | Milestone 1 |
| `calcum-workers` | `worker-oci`, `worker-colab`, `worker-chaos` (chaOS PVH ELF), `broker-chaos` (Proxmox host broker) | Tiny auditable security boundary for volunteers and isolated `x86_64-unknown-none` `chaos.sub-net.at` CI deploys. | Milestone 3 |
| `calcum-hub` | `hub` (`axum`, Postgres migrations, S3 CAS, bare Git Smart HTTP, async Science CI), `audit-runner` (M4), `web/` (`calcum.org`) | Keeps server migrations, web assets, and ops release cadence separate from offline CLI and volunteer binaries. | Milestone 3 |

Sub-Net production deployment config (DNS, HAProxy, TLS, NetBox, Ansible) stays in `/home/sub/repos/sub-net/ansible`, never inside public `calcum` repositories.
Each hosted scientific study (such as `sub/superconductor.git`) is its own user Git repository on the hub.

### Versioning rule across repositories

1. `calcum-core` publishes tagged releases (`v0.1.0`, `v0.2.0`) and `calcum-workers`, `calcum-hub`, and `calcum-runtimes` (`calcum-entry`) pin exact `calcum-core` tags.
2. `calcum-registry` publishes signed tags (`reg-2026.12.1`) referenced by `upf_registry_version` and `upf_registry_sha256` inside protocols.
3. Milestone 1 starts with only three repos (`calcum`, `calcum-runtimes`, `calcum-registry`). `calcum-workers` and `calcum-hub` are created when Milestone 3 starts.

## 7. Project Naming and Domains (Resolved)

Selected **Calcum** (`calcum`) on 2026-12-20 after live verification (see [HANDOVER_NAMING.md](HANDOVER_NAMING.md)):

- **CLI / Crate / GitHub:** `calcum`, `crates.io/crates/calcum` (free), `github.com/calcum` (free).
- **Registered domains (requested 2026-12-20):** `calcum.org` (primary web and hub), `calcum.eu`, `calcum.net`, and `calcum.at` (redirects or regional mirrors).

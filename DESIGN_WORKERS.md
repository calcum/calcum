# Calcum Worker Profiles and Multi-Agent Protocol Design (v0.4)

This document defines the exact runtime contract for `linux_bwrap`, `colab_ephemeral`, and `chaos_unikernel` workers plus the multi-agent research workflow.
It aligns strictly with [SPEC.md](SPEC.md) (v0.4) and [DESIGN_HUB.md](DESIGN_HUB.md) (v0.3).

## 1. Common Worker Contract

Every worker profile uses outbound-only hub polling (zero inbound firewall ports):

1. Authenticate with a hybrid `Ed25519 + ML-DSA-65` key bound to an allowlisted operator (`worker_id = wk_<32-hex>`).
2. Poll `POST /v1/worker/lease` advertising `worker_profile`, supported engines, CPU cores, RAM, and max wall-time budget.
3. Verify the hub signature on the assignment, verify `workunit_id` matches the JCS hash of the canonical JSON manifest, and check `hard_deadline_at`.
4. Run the job in isolation, call `POST /v1/worker/submit` (idempotent on `assignment_id`) to register signed `evidence.json` and receive checksum-bound presigned `PUT` URLs for missing hashes, upload the artifacts to CAS, and call `POST /v1/worker/finalize`.
5. Send heartbeats every 120 s on jobs over 5 min (bounded by `hard_deadline_at`).

## 2. Profile A: `linux_bwrap` (Native Bubblewrap + Locked `conda-forge` Runtime)

Calcum runs solvers natively without Docker or Podman.
The Rust `calcum` host binary installs a SHA-256-locked upstream `conda-forge` environment (`calcum install-runtime --lock envs/qe-7.2/lock.json --lock-sha256 sha256:<trusted-digest>`) using verified `micromamba`, verifies the runtime tree and every UPF SHA-256 on the host, and executes `calcum-entry` inside `bubblewrap` (`bwrap`) with optional `systemd-run --user --scope` memory and CPU limits.

```bash
bwrap \
  --unshare-net --unshare-pid --unshare-uts \
  --die-with-parent --new-session --clearenv \
  --ro-bind /usr /usr --ro-bind /lib /lib --ro-bind /lib64 /lib64 \
  --ro-bind ~/.cache/calcum/envs/qe-7.2 ~/.cache/calcum/envs/qe-7.2 \
  --ro-bind /usr/bin/calcum-entry /usr/local/bin/calcum-entry \
  --ro-bind /var/cache/calcum/upf /upf \
  --ro-bind /run/calcum/job-01/input /in \
  --bind /run/calcum/job-01/output /out \
  --proc /proc --dev /dev --tmpfs /tmp --tmpfs /work \
  -- /usr/local/bin/calcum-entry --protocol /in/protocol.json --workunit /in/workunit.json --out-dir /out
```

### Host timeout and safe `/out` ingestion

The private signing key never enters the sandbox.
On timeout, the host kills `bwrap` (`SIGKILL`), `--die-with-parent` terminates the entire PID namespace atomically, and the host synthesizes a signed `status: "timeout"` evidence bundle.
All `/out` reads use descriptor-relative `openat` + `O_NOFOLLOW`, rejecting symlinks, hard links, devices, single files over `16 MiB`, and aggregate outputs over `32 MiB`.

## 3. Profile B: `colab_ephemeral` (Google Colab Indie Worker)

Colab VMs do not run nested rootless Podman and do not execute the Debian OCI image digest.
`colab_ephemeral` therefore declares its own honest runtime identity: `runtime_class: "colab_conda_qe72"` pinned by the SHA-256 hash of a locked `conda-lock` manifest plus verified `micromamba` binary hash.

### Execution sequence (`colab/worker_bootstrap.sh`)

1. Operator starts a Colab notebook with a short-lived revocable enrollment token.
2. Bootstrap downloads the signed static Rust `worker-colab` binary, verifies its SHA-256, installs locked `qe=7.2` packages, and verifies curated UPFs against `upf_registry.json`.
3. `worker-colab` leases Tier 1 jobs (under 20 min) and enforces a conservative local wall-clock TTL (for example, stop leasing after 4 h of uptime, never relying on undocumented Colab session-time APIs) plus a detached kill watchdog matching the `colab_runner.py` safety pattern.

### Trust and pairing boundary

- Evidence carries `worker_profile: "colab_ephemeral"` and `runtime_class: "colab_conda_qe72"`.
- Under the explicit cross-runtime replication policy, a `qe-pw` Colab result must pair with one `linux_oci` worker to reach `replicated_alpha`. Two Colab runs alone never form quorum.

## 4. Profile C: `chaos_unikernel` (Sub-Net Ring-0 Worker via Host Broker)

`chaos_unikernel` runs pure-Rust `no_std + alloc` binaries as Ring-0 PVH ELFs (`x86_64-unknown-none`, target ~60 ms boot) on Proxmox VE (`prox02` to `prox05`) via `https://chaos.sub-net.at`.

### Why a trusted Linux host broker sits in front of chaOS

A bare `x86_64-unknown-none` PVH ELF does not carry a full TLS 1.3 + HTTPS stack, and keeping a long-term Ed25519 key inside the same Ring-0 VM that parses untrusted JSON/XML would expose the key if a parser bug occurred.
`chaos_unikernel` therefore splits cleanly across a hardware VM boundary:

1. **Trusted Linux host broker (`broker-chaos` on `proxcluster01`):** handles outbound HTTPS/TLS to the hub, verifies hub assignment signatures, holds the long-term Ed25519 key **outside** the untrusted VM, stages canonical JSON inputs over a framed local virtio/L2 channel, and signs verified outputs returned by the VM.
2. **Ephemeral chaOS PVH VM (`VMID 9100` to `9199`, CPU-only, no VFIO GPU):** boots from a signed PVH ELF, runs strictly one `no_std` pure-Rust workload (`hull-lp`, `flex-bilayer`, or stateless anchor JSON/AST/drift validation) over strict JSON bytes, returns the deterministic result frame to the broker, and resets cleanly.

### Trust scope

- `chaos_unikernel` never executes Fortran (`qe-pw`) or Python (`mace-relax`).
- Anchor validation verdicts from `chaos_unikernel` protect the coordinator from hostile JSON/XML parsing and serve as an independent verification signal, never as a second `qe-pw` compute vote.

## 5. Multi-Agent Collaboration Protocol (`SKILL.md` + Rust `mcp`)

Five explicit roles run over one static Rust `mcp` binary (Milestone 2) using BYO agent runtimes (`Claude Code`, `Hermes`, `Kimi`, `Codex`, `Antigravity`, `OpenClaw`):

1. **Scout Agent:** queries settled public ledger entries (`negative_evidence` and existing protocols) and literature APIs. Treats all scraped PDF and web text as untrusted data isolated from tool-calling instructions to block prompt injection.
2. **Formulator Agent:** writes `protocol.json`, `workunit.json`, and `claim.json` with relevant controls and runs local `validate`.
3. **Executor Agent:** runs local `linux_oci` jobs or submits to the hub, tracking `replicated_alpha` and `needs_diagnosis` outcomes.
4. **Hostile Referee Agents (trusted server-side runners in Milestone 4):** minimum two distinct LLM vendors inspect only canonical `claim.json`, generated `pw.in`, `evidence.json`, and live DOI lookups without seeing persuasive author chat.
5. **Counter-Claimant Agent:** writes a competing work-unit or tighter protocol and submits a linked counter-claim.

## 6. Fair Paper-Audit Walkthrough (`paper_audit`)

1. Scout Agent extracts stated coordinates, cutoffs, and claimed values from a published paper PDF, recording exact page, table, and equation spans plus `inferred: true` on any parameter not printed verbatim.
2. If required inputs are omitted from the paper, the user publishes status `not_assessable_missing_inputs` with exact citations.
3. If inputs are complete, Formulator builds the work-units and controls, and one `colab_ephemeral` + one `linux_oci` worker execute the `qe-pw` jobs while the `chaos_unikernel` anchor verifies schema and drift.
4. After replication, trusted cross-vendor referees check transcription accuracy against the source PDF.
5. The public board displays the paper DOI under the neutral label `reproduced_under_protocol` or `not_reproduced_under_protocol`, with every raw `pw.in` and XML artifact downloadable and an open correction/appeal channel.

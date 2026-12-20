# Case Study: Hosting `superconductor` on Calcum (v0.2)

This document reviews `/home/sub/repos/superconductor` (82 commits, 10 phases, 205 scripts, 145 result folders) and shows how a Git-backed platform with CAS and async Science CI hosts it cleanly.

## 1. What Actually Happened in `superconductor`

Between 2026-12-11 and 2026-12-20, the `superconductor` repo ran a 10-phase discovery and falsification campaign:

1. **Broad exploration and self-falsification (Phases 1 to 7):** Tested hydrides (`PdH4`, `PtH4`, `Li2BH6`), borocarbides, layered honeycombs (`MgLiB4`, `LiB2C2`), and 124 MACE-screened nitrides. Honest LP hull and DFPT checks killed almost every early candidate (`Li2BH6` sat at `+412 meV/atom` and went L-mode unstable below 14 GPa).
2. **Pivot to bilayer nickelate oxyfluorides (Phases 8 to 10):** Focused on `La_{1+y}Ba_{2-y}Ni2O5F2` (`I4/mmm` and rotated `Ccce`), running `PBE+U` relaxations, 15-phase hulls, `G-AFM` checks, phonon modes, and pure-$D_{4h}$ 4-orbital FLEX sweeps.
3. **Five hostile cross-vendor audit rounds:** Audits by Gemini (Omni), Claude Opus 5.5, GPT-6 Luna, Kimi `k3.1-pro`, and Claude Fable 5.2 caught projector mixing (`atomic` vs `ortho-atomic`), a broken hand-built `BaNiF4` structure, a `Ba 4e` Wyckoff shift, a spin-collapsed FM record, a retracted `Sr3Ni2O5Cl2` insulating control, and Table 4 vs Figure 3 drift.

### Six manual pain points seen in the repo

| Pain point | Evidence in repo | Root cause |
|---|---|---|
| Script sprawl | `205` ad-hoc scripts in `scripts/` | Every phase duplicated QE install, UPF fetches, `pw.in` builders, and regex parsers |
| Unindexed raw outputs | `145` mixed folders in `results/` | No uniform schema or content-addressed store |
| Colab billing risk | `.colab_watchdog/` + `colab_runner.py` systemd timers | Ephemeral Colab sessions needed manual TTL watchdogs |
| Late physics traps | Projector mixing and bad `BaNiF4` caught at v3/v4 | No pre-compute `protocol_id` gate or symmetry diagnostics |
| 4-way prose drift | Repeated commits syncing `PHASE10_REPORT.md`, `PAPER_DRAFT.md`, `manuscript.tex`, and figures | Numbers copied manually instead of bound to CAS evidence |
| Buried dead ends | Phases 1 to 9 moved into `docs/archive/` | Standard paper repos hide negative evidence behind one final PDF |

## 2. Three-Store Hybrid with Race-Free Async Science CI

```mermaid
flowchart TD
    G["Git Backend (bare repo per project)"] -->|"Fast pre-receive (< 200 ms) -> async outbox"| H["Hub Coordinator (axum + Postgres)"]
    H -->|"Async Tier 0 + public-cache dedup + job queue"| W["Workers (linux_oci, colab_ephemeral, chaos_unikernel via broker)"]
    W -->|"Raw pw.in, XML, pw.out, evidence.json (<= 32 MiB agg)"| C["Content-Addressed Store (S3 CAS)"]
    C -->|"Immutable evidence_set in CAS/DB + optional refs/calcum/evidence/<sha>"| G
```

1. **Git backend (human and agent workspace):** Stores only small diffable manifests (`protocols/*.json`, `workunits/*.json`, `claims/*.json`, `manuscript/`). Every phase is a real Git branch (target `< 2 MiB` repo size even after 500 jobs).
2. **Async Science CI (no push DoS, no lock-write races):** `pre-receive` enforces only ref protection (no force-push or ledger deletion), pack-size caps, and fast syntax checks (`< 200 ms`). `post-receive` enqueues an async outbox job for Tier 0 validation, public-cache deduplication, and job dispatch.
3. **Immutable evidence sets (never mutating user branches):** Settled quorum bundles and comparator verdicts live immutably in CAS + PostgreSQL. Optionally, one hub compare-and-swap writer publishes read-only refs under `refs/calcum/evidence/<commit-sha>` with receive hooks disabled on `refs/calcum/*`, eliminating merge conflicts and push loops.

## 3. How `superconductor` Runs Better on the Platform

| Step in `superconductor` | Manual process (before) | Platform process (after) |
|---|---|---|
| Screening 124 candidates (Phase 7) | Custom Colab scripts + CSVs | Declarative batch + pinned `mace-relax` Tier 0 filter (Milestone 2). All 124 outcomes stay searchable. |
| Running 15 hull reference phases | Recomputed locally across scripts | Public settled cache returns `NiO`, `BaF2`, `La2O3`, and `O2` instantly for 0 `vCU` under matching `protocol_id`. |
| Catching `atomic` vs `ortho-atomic` mixing | Caught late during v3/v4 audit | Rejected by async Tier 0 gate before queuing DFT compute. |
| Catching bad `BaNiF4` coordinates | Hand-built bad CIF entered hull | `moyo` symmetry + distance diagnostics flag broken structures early. |
| Running on Colab safely | Custom `.colab_watchdog/` systemd timers | Built-in `colab_ephemeral` conservative TTL watchdog + mandatory pairing with one `linux_oci` worker. |
| Running FLEX and LP hull sweeps | Python scripts on one host | Pure-Rust `hull-lp` and `flex-bilayer` scale on `chaos_unikernel` PVH nodes via `broker-chaos` (Milestone 3). |
| Syncing tables, figures, and draft | Manual edits across 4 files | `calcum render` (Milestone 2) populates `{{ref:alias.observable}}` slots directly from settled evidence hashes (still audited for alias accuracy). |
| Retracting `Sr3Ni2O5Cl2` control | Edited text manually | New `claim_revision_id` records an explicit adjudication citing the 2026 DOI. |
| Showing honest dead ends | Buried Phases 1 to 9 in `docs/archive/` | Public timeline displays all 10 phases and every failed branch transparently. |

# Calcum Code Storage and Auth Design (v0.1)

This document defines where Calcum stores platform code, user research repos, and raw solver artifacts, and how humans, agents, workers, and platform services authenticate.
It pairs with [PLAN.md](PLAN.md), [DESIGN_HUB.md](DESIGN_HUB.md), and [DESIGN_WORKERS.md](DESIGN_WORKERS.md).

## 1. Where Code and Data Live (Three Separate Tiers)

Calcum never mixes platform source code, hosted user research repos, and heavy binary solver outputs.

### Tier 1: Platform source code (five repos)

- **Primary forge, CI, and OCI registry:** Sub-Net's public Forgejo (`git.exil.es/calcum/*`) runs Forgejo Actions to compile Rust binaries, check `no_std` targets, build and publish signed `git.exil.es/calcum/qe-7.2` OCI images, and sign registry releases.
- **Public mirror:** automated push mirrors publish all five repos to `github.com/calcum/*` as a read-only community mirror (no GitHub Actions, no GHCR).
- **Sub-Net deployment and infra boundary:** DNS, HAProxy/Varnish, TLS, NetBox, LXCs, Authentik blueprints, Stalwart domains, and Ansible stay private in `/home/sub/repos/sub-net/ansible`. The owning `hermes -p sub-net` profile (`k3.1-pro-highspeed` on `kimi-coding`) runs those infra plays after owner approval.

### Tier 2: Hosted research repos (user claims and manifests)

Each study (such as `sub/superconductor.git`) lives as a bare Git repo served directly by `calcum-hub` over authenticated Git Smart HTTP (`https://git.calcum.org/<owner>/<repo>.git`).

- **Why built-in bare Git instead of a second full Forgejo:** one user database, strict `< 200 ms` `pre-receive` Science CI hooks, direct control over hub-owned read-only `refs/calcum/evidence/*` refs, and a focused forensics UI instead of a full GitHub clone.
- **Disk and backup:** bare repos sit on a ZFS dataset (`/srv/calcum/git/`) with hourly snapshots and encrypted offsite backups. Users can mirror their study repo to GitHub or Forgejo anytime.
- **Strict size hygiene:** Git stores only small JSON/YAML manifests, claims, and manuscripts. Raw solver files never enter Git.

### Tier 3: Raw solver artifacts, Postgres, and Mail

- **Content-addressed store (CAS):** write-once CAS reusing Sub-Net's `chaOS-blobd` design (adapted from `/home/sub/repos/nfa/chaOS-blobd`) running as a **chaOS PVH unikernel** over Raw-L2 (`0x88B5`, `virtio-pmem` hot-append), paired with the authenticated HTTPS write gateway inside the single `calcum-hub01` Linux LXC. Hard caps remain `16 MiB` per file and `32 MiB` aggregate per job.
- **PostgreSQL:** dedicated `calcum` database and least-privilege `calcum_hub` role on the **NFA Patroni Postgres cluster (`nfa-pg`)**, keeping Sub-Net's critical core infra `pg-main` untouched. Stores canonical JCS `BYTEA`, search `JSONB`, job queues, `vCU` ledgers, and WAL backups.
- **Email (`Stalwart`):** add `calcum.org`, `calcum.eu`, `calcum.net`, and `calcum.at` (plus `nfa.rs` if desired) with per-domain DKIM keys to the existing Exiles Stalwart instance. Reuses warm IP reputation and rDNS instead of maintaining another mail LXC.

## 2. Four-Actor Auth and Post-Quantum Signature Model

Pure Ed25519 is not post-quantum safe against a future quantum computer running Shor's algorithm, while SHA-256 content hashes stay safe (128-bit Grover security).
In 0.2.0, Calcum verifies both Ed25519 and ML-DSA-65 signatures on each `EvidenceBundle` and `AuditReport` (`hybrid_ed25519_mldsa65`, using `no_std` `fips204` for NIST FIPS 204).
Adjudications require an OIDC-authenticated admin session. Each adjudication binds the `decision_id` to the verified SHA-256 digest of the rationale. Post-quantum auditor-key signing of adjudications is deferred.
The offline root key can also use NIST FIPS 205 `SLH-DSA-SHA2-128s`.

| Actor | Auth mechanism | Scopes and TTL | Secret storage |
|---|---|---|---|
| Humans (`calcum.org` web) | Standard OIDC via a new **Calcum Brand + Application** on Sub-Net's community Authentik cluster (`nfa-auth01-03`, same cluster as `auth.nfa.rs` and `auth.exil.es`) served at `auth.calcum.org`. Invite-only in Milestone 3 (`g-calcum-*` groups), open Passkeys/GitHub/ORCID in Milestone 4. | Browser sessions (`HttpOnly`, `SameSite=Lax`, short TTL). Manage account, mint PATs, enroll or revoke workers, file appeals. | Community Authentik (`nfa-auth01-03`, never `.edu` gated) |
| CLI and AI agents (`calcum`, `calcum-mcp`, `git push`) | `calcum login` via Authentik OAuth2 `device_code` flow (`https://auth.calcum.org/device`) exchanges for a scoped Personal Access Token (`cal_pat_...`, SHA-256 hashed in Postgres) | Fine-grained scopes (`git:push`, `claims:write`, `workunits:submit`) plus daily `vCU` spend cap. 30 to 90 day TTL, instant revoke. | OS keyring or `~/.config/calcum/credentials` (`0600`) |
| Workers (`worker-oci`, `worker-colab`, `broker-chaos`) | Per-worker hybrid `Ed25519 + ML-DSA-65` identity (`worker_id = wk_<32-hex>` fingerprint of canonical public key bundle) enrolled via 15 min one-time token (`cal_enr_...`) | Ed25519 signs live HTTP requests (`+/- 60 s` replay window). Hybrid `Ed25519 + ML-DSA-65` signs every archival `evidence.json`. | Host `/etc/calcum/worker.key` (`0600`) or broker host. Never inside Podman or chaOS VM. |
| Platform trust roots (Hub, Registry, Audit Runners) | Split offline root key (`hybrid_ed25519_mldsa65` or `slh_dsa_128s`), hub TLS certificate, and `trusted_audit_runners` hybrid keys | Offline root signs `upf_registry.json`, `containers.lock.json`, and hub key rotation. In 0.2.0, assignment leases are TLS-authenticated; `hub_signature` is reserved. | Offline root in OpenBao or hardware key. Online key via OpenBao and systemd `LoadCredentialEncrypted`. |

## 3. Security Rules for Auth Flows

1. **Zero institutional gating.** Email/Passkey, GitHub, and ORCID give equal access. No `.edu` email or academic affiliation is ever required.
2. **Colab never gets a long-lived PAT.** Operators run `calcum worker token --profile colab --ttl 6h` to mint a one-time `cal_enr_...` enrollment token. The Colab notebook generates an in-memory Ed25519 keypair valid for 6 hours with `worker:colab` scope only.
3. **Containers and chaOS VMs stay secret-free.** No PAT, enrollment token, or Ed25519 private key ever mounts into a Podman solver container or enters a chaOS PVH unikernel.
4. **Prompt-injection blast radius cap for AI agents.** Agents (`Scout`, `Formulator`, `Executor`) run with scoped PATs that lack admin or worker-enrollment rights and enforce a hard daily `vCU` spend cap per token.
5. **Strict group isolation on shared community Authentik.** Because `auth.calcum.org` shares `nfa-auth01-03` with `auth.nfa.rs` and `auth.exil.es`, provision it strictly via Ansible blueprints (`playbooks/setup_nfa_authentik.yml`) with isolated `g-calcum-user`, `g-calcum-operator`, and `g-calcum-admin` groups bound by application policy. A Calcum account never inherits `g-nfa-*` or `g-exiles-*` access.
6. **Git Smart HTTP auth reuses PATs.** `git push https://git.calcum.org/<owner>/<repo>.git` accepts `cal_pat_...` with `git:push` scope over TLS (optional SSH key push via a small `russh` gateway in Milestone 4).

## 4. Rollout by Milestone

- **Milestone 1 (offline):** local Ed25519 keypair at `~/.config/calcum/local.ed25519` for `execution_mode: "local"` signing only. Zero server auth required.
- **Milestone 3 (allowlisted alpha):** add `auth.calcum.org` Brand + Application + `g-calcum-*` groups on `nfa-auth01-03` via Ansible (DNS via NetBox/DNSSync + edge HAProxy/Varnish, client secret in OpenBao), `device_code` -> `cal_pat_...` for CLI and `git push`, `cal_enr_...` + Ed25519 request signing for `linux_oci`, `colab_ephemeral`, and `broker-chaos`.
- **Milestone 4 (public launch on `calcum.org`):** enable open registration plus Passkeys, GitHub, and optional ORCID sources on the `auth.calcum.org` brand, plus optional SSH Git push.

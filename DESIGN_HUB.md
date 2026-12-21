# Calcum Hub API, Database, Git CI, and Forensics Design (v0.3)

This document defines the Milestone 3 hub, PostgreSQL schema, CAS store, asynchronous Git Science CI, and public forensics model.
It aligns strictly with [SPEC.md](SPEC.md) (v0.4) and [DESIGN_WORKERS.md](DESIGN_WORKERS.md) (v0.3).

## 1. Speedrun-Grade Forensics and Fair Paper Audits

The hub hosts two claim kinds on `protocol_id` category boards:

1. **`original_claim`:** An independent researcher or agent submits a new hypothesis, controls, and assertions.
2. **`paper_audit`:** A user or agent transcribes a published paper (DOI or arXiv ID) into `claim.json` with source page, table, and equation spans plus explicit `inferred` flags on any parameter not printed verbatim in the paper.

To avoid false public accusations from transcription bugs, `paper_audit` uses neutral states: `transcription_unverified`, `not_assessable_missing_inputs`, `reproduced_under_protocol`, `not_reproduced_under_protocol`, and `contested`.
Every public `paper_audit` includes an appeal and correction path for authors or community reviewers.

## 2. PostgreSQL Schema (Canonical Bytes + Relational Integrity)

PostgreSQL 16+ stores exact signed RFC 8785 JCS bytes (`BYTEA`) alongside `JSONB` search projections so signatures verify losslessly without `JSONB` reserialization drift.

```sql
CREATE TABLE accounts (
    account_id        UUID PRIMARY KEY,
    handle            TEXT UNIQUE NOT NULL,
    role              TEXT NOT NULL CHECK (role IN ('author', 'operator', 'auditor', 'admin')),
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE operators (
    operator_id       UUID PRIMARY KEY REFERENCES accounts(account_id),
    trust_tier        TEXT NOT NULL CHECK (trust_tier IN ('allowlisted', 'anchor', 'revoked')),
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE workers (
    worker_id         TEXT PRIMARY KEY CHECK (worker_id ~ '^wk_[0-9a-f]{32}$'),
    operator_id       UUID NOT NULL REFERENCES operators(operator_id),
    profile           TEXT NOT NULL CHECK (profile IN ('linux_bwrap', 'colab_ephemeral', 'chaos_unikernel')),
    key_alg           TEXT NOT NULL CHECK (key_alg IN ('hybrid_ed25519_mldsa65', 'ed25519')),
    public_key_bytes  BYTEA NOT NULL,
    public_key_sha256 TEXT UNIQUE NOT NULL CHECK (public_key_sha256 ~ '^sha256:[0-9a-f]{64}$'),
    status            TEXT NOT NULL CHECK (status IN ('active', 'quarantined', 'revoked')),
    last_seen_at      TIMESTAMPTZ,
    CHECK (worker_id = 'wk_' || substring(public_key_sha256 from 8 for 32)),
    UNIQUE (worker_id, profile, operator_id)
);

CREATE TABLE upf_registries (
    registry_version  TEXT PRIMARY KEY,
    registry_sha256   TEXT UNIQUE NOT NULL CHECK (registry_sha256 ~ '^sha256:[0-9a-f]{64}$'),
    canonical_jcs     BYTEA NOT NULL,
    hub_signature     TEXT NOT NULL,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE protocols (
    protocol_id       TEXT PRIMARY KEY CHECK (protocol_id ~ '^sha256:[0-9a-f]{64}$'),
    engine            TEXT NOT NULL,
    engine_version    TEXT NOT NULL,
    upf_registry_ver  TEXT REFERENCES upf_registries(registry_version),
    canonical_jcs     BYTEA NOT NULL,
    search_json       JSONB NOT NULL,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE workunits (
    workunit_id       TEXT PRIMARY KEY CHECK (length(workunit_id) = 71),
    protocol_id       TEXT NOT NULL REFERENCES protocols(protocol_id),
    engine            TEXT NOT NULL,
    task              TEXT NOT NULL,
    tier              SMALLINT NOT NULL CHECK (tier IN (0, 1, 2)),
    fixed_vcu_price   BIGINT NOT NULL CHECK (fixed_vcu_price >= 0),
    visibility        TEXT NOT NULL CHECK (visibility IN ('private', 'public', 'canary_private')),
    canonical_jcs     BYTEA NOT NULL,
    quorum_state      TEXT NOT NULL CHECK (quorum_state IN ('queued', 'running', 'replicated_alpha', 'needs_diagnosis'))
);

-- Retryable lease attempts (separate from counted quorum votes)
CREATE TABLE assignment_attempts (
    assignment_id     UUID PRIMARY KEY,
    workunit_id       TEXT NOT NULL REFERENCES workunits(workunit_id),
    worker_id         TEXT NOT NULL,
    worker_profile    TEXT NOT NULL,
    operator_id       UUID NOT NULL,
    claim_revision_id TEXT REFERENCES claim_revisions(claim_revision_id),
    lease_expires_at  TIMESTAMPTZ NOT NULL,
    hard_deadline_at  TIMESTAMPTZ NOT NULL,
    hub_signature     TEXT NOT NULL,
    state             TEXT NOT NULL CHECK (state IN ('leased', 'submitted', 'expired', 'failed_upload', 'adjudicated')),
    FOREIGN KEY (worker_id, worker_profile, operator_id) REFERENCES workers(worker_id, profile, operator_id),
    UNIQUE (assignment_id, workunit_id, worker_id, worker_profile, operator_id)
);

CREATE TABLE evidence_bundles (
    evidence_id       UUID PRIMARY KEY,
    assignment_id     UUID UNIQUE NOT NULL,
    workunit_id       TEXT NOT NULL,
    worker_id         TEXT NOT NULL,
    worker_profile    TEXT NOT NULL,
    operator_id       UUID NOT NULL,
    runtime_class     TEXT NOT NULL,
    runtime_digest    TEXT NOT NULL,
    status            TEXT NOT NULL,
    evidence_sha256   TEXT UNIQUE NOT NULL CHECK (evidence_sha256 ~ '^sha256:[0-9a-f]{64}$'),
    canonical_jcs     BYTEA NOT NULL,
    observables_json  JSONB,
    worker_sig        TEXT NOT NULL,
    counted_vote      BOOLEAN NOT NULL DEFAULT false,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    FOREIGN KEY (assignment_id, workunit_id, worker_id, worker_profile, operator_id)
        REFERENCES assignment_attempts(assignment_id, workunit_id, worker_id, worker_profile, operator_id),
    UNIQUE (evidence_id, evidence_sha256)
);

-- One counted vote per operator per workunit (allows retries of failed attempts)
CREATE UNIQUE INDEX uq_counted_vote_per_operator
    ON evidence_bundles (workunit_id, operator_id)
    WHERE counted_vote = true;

CREATE TABLE artifacts (
    sha256            TEXT PRIMARY KEY CHECK (sha256 ~ '^sha256:[0-9a-f]{64}$'),
    media_type        TEXT NOT NULL,
    size_bytes        BIGINT NOT NULL CHECK (size_bytes >= 0 AND size_bytes <= 16777216),
    cas_key           TEXT UNIQUE NOT NULL,
    verified_sha256   BOOLEAN NOT NULL DEFAULT false,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE evidence_artifacts (
    evidence_id       UUID NOT NULL,
    evidence_sha256   TEXT NOT NULL,
    role              TEXT NOT NULL CHECK (role IN ('manifest', 'qe_input', 'qe_xml', 'qe_stdout', 'evidence_json')),
    artifact_sha256   TEXT NOT NULL REFERENCES artifacts(sha256),
    PRIMARY KEY (evidence_id, role),
    FOREIGN KEY (evidence_id, evidence_sha256) REFERENCES evidence_bundles(evidence_id, evidence_sha256),
    CHECK (role <> 'evidence_json' OR artifact_sha256 = evidence_sha256)
);

CREATE TABLE claims (
    claim_id          TEXT PRIMARY KEY,              -- clm-2026-0001
    author_account_id UUID NOT NULL REFERENCES accounts(account_id),
    claim_kind        TEXT NOT NULL CHECK (claim_kind IN ('original_claim', 'paper_audit')),
    source_doi        TEXT,
    source_arxiv      TEXT,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE claim_revisions (
    claim_revision_id TEXT PRIMARY KEY CHECK (length(claim_revision_id) = 71),
    claim_id          TEXT NOT NULL REFERENCES claims(claim_id),
    protocol_id       TEXT NOT NULL REFERENCES protocols(protocol_id),
    canonical_jcs     BYTEA NOT NULL,
    compute_state     TEXT NOT NULL,
    review_state      TEXT NOT NULL,
    transcription_json JSONB,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE trusted_audit_runners (
    runner_id         TEXT PRIMARY KEY,
    key_alg           TEXT NOT NULL CHECK (key_alg IN ('hybrid_ed25519_mldsa65', 'ed25519')),
    public_key_bytes  BYTEA NOT NULL,
    public_key_sha256 TEXT UNIQUE NOT NULL CHECK (public_key_sha256 ~ '^sha256:[0-9a-f]{64}$'),
    status            TEXT NOT NULL CHECK (status IN ('active', 'revoked'))
);

CREATE TABLE audit_reports (
    audit_id          UUID PRIMARY KEY,
    claim_revision_id TEXT NOT NULL REFERENCES claim_revisions(claim_revision_id),
    runner_id         TEXT NOT NULL REFERENCES trusted_audit_runners(runner_id),
    vendor            TEXT NOT NULL,
    model_id          TEXT NOT NULL,
    prompt_sha256     TEXT NOT NULL,
    response_sha256   TEXT NOT NULL,
    major_count       INT NOT NULL CHECK (major_count >= 0),
    minor_count       INT NOT NULL CHECK (minor_count >= 0),
    findings_json     JSONB NOT NULL,
    runner_sig        TEXT NOT NULL,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (claim_revision_id, vendor)
);

CREATE TABLE adjudications (
    adjudication_id   UUID PRIMARY KEY,
    claim_revision_id TEXT NOT NULL REFERENCES claim_revisions(claim_revision_id),
    actor_account_id  UUID NOT NULL REFERENCES accounts(account_id),
    new_review_state  TEXT NOT NULL,
    rationale_cas     TEXT NOT NULL REFERENCES artifacts(sha256),
    actor_sig         TEXT NOT NULL,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE credit_ledger (
    entry_id          UUID PRIMARY KEY,
    idempotency_key   TEXT UNIQUE NOT NULL,          -- escrow:<claim_rev>:<wu> | reward:<ev> | refund:<claim_rev>:<wu>
    account_id        UUID NOT NULL REFERENCES accounts(account_id),
    delta_vcu         BIGINT NOT NULL,
    reason            TEXT NOT NULL,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);
```

### Scheduler pairing and secrecy invariants

1. For `qe-pw`, if one counted vote has `worker_profile = 'colab_ephemeral'`, the scheduler restricts the second lease strictly to `linux_bwrap`. `chaos_unikernel` never counts as a second `qe-pw` compute vote.
2. Public `GET` endpoints and global work-unit deduplication return ONLY rows where `workunits.visibility = 'public'` AND `quorum_state IN ('replicated_alpha', 'needs_diagnosis')`. Pre-quorum assignments, private projects, and `canary_private` work-units never leak.
3. Failed attempts expire at `hard_deadline_at`, freeing the operator to retry or allowing another operator to lease.

## 3. CAS Upload and Finalization Contract

- Bucket key: `cas/sha256/<first2>/<next2>/<full64>` (write-once object lock).
- Size caps: `<= 16 MiB` per single artifact and `<= 32 MiB` aggregate per job.
- Verification: presigned `PUT` enforces expected `Content-Length` and `x-amz-checksum-sha256` (or the hub streams and hashes objects before setting `artifacts.verified_sha256 = true`). Raw S3 ETags are never trusted as SHA-256.
- Finalization: `POST /v1/worker/finalize` succeeds only when every required artifact role for `evidence.status` (including `evidence_json`) has `verified_sha256 = true` and total bundle size is `<= 32 MiB`.

## 4. Asynchronous Git Science CI (No Push DoS, No Lock Races)

Each project has a bare Git repo served via authenticated Smart HTTP with optional mirrors to Forgejo or GitHub.

1. **Fast `pre-receive` (< 200 ms):** enforces ref protection (no force-push or deletion of ledger branches/tags), max pack size, max changed files, and strict YAML/JSON syntax limits only. Never runs MACE, symmetry, or DFT inside `pre-receive`.
2. **Async Science CI outbox:** `post-receive` inserts one transactional outbox row `(repo_id, commit_sha)` and returns immediately. An async hub worker runs Tier 0 validation, public-cache deduplication, and job enqueueing, reporting pending or rejected status via API and commit status checks.
3. **Zero user-branch `evidence.lock` races:** the hub NEVER pushes commits onto user branches. Settled quorum evidence sets live immutably in CAS + Postgres. Optionally, a single hub compare-and-swap writer updates read-only hub-owned refs (`refs/calcum/evidence/<commit-sha>`) with receive hooks explicitly disabled on `refs/calcum/*`.

## 5. Hub HTTP API Surface (Rust `axum`, IPv6-First `[::]`)

| Method and path | Auth and behavior |
|---|---|
| `POST /v1/protocols` | Authenticated author: register canonical `protocol.json` and return `protocol_id` |
| `POST /v1/claims` | Authenticated author: enqueue async Tier 0 gate and escrow `3.0x` `vCU` keyed by `escrow:<rev>:<wu>` |
| `POST /v1/claims/{claim_id}/counter` | Authenticated author: create counter-claim revision linked to target revision |
| `POST /v1/claims/{rev_id}/audits` | Authenticated `trusted_audit_runners` only (self-uploaded author JSON rejected) |
| `POST /v1/worker/lease` | Authenticated worker Ed25519 sig: return hub-signed assignment and `hard_deadline_at` |
| `POST /v1/worker/heartbeat` | Extend `lease_expires_at` up to `hard_deadline_at` |
| `POST /v1/worker/submit` | Submit signed `evidence.json` and return checksum-bound presigned `PUT` URLs |
| `POST /v1/worker/finalize` | Verify required artifact SHA-256s, invoke anchor comparator, settle idempotent `vCU` |
| `GET /v1/claims`, `/v1/workunits/{id}`, `/v1/artifacts/{sha}` | Public read-only, strictly filtered to settled `visibility = 'public'` records |

# Calcum Verification Specification (v0.4)

This specification defines the schemas, unit conversions, drift comparator, assertion DSL, and security boundaries for **Calcum**, our open first-principles verification platform.
This revision (v0.4) resolves all Milestone 1 No-Go blockers (B01 to B07, R3-01, R3-02, R3-07) and Milestone 3 schema defects (R3-03 to R3-06) from the Kimi `k3.1-pro` Round 3 audit.

## 1. Goals and Core Rules

The platform connects two layers through one shared canonical JSON contract:

1. **Local runner (`cli`).** Humans and AI agents run pinned scientific engines from declarative manifests into a local content-addressed store (CAS).
2. **Volunteer network (`worker` and `hub`).** Allowlisted operators donate idle CPU cycles to cross-check queued calculations.

Five rules govern every component:

1. **No credential gate.** Any person or agent submits claims without a university email or endorser.
2. **Declarative jobs only.** Workers execute only signed, whitelisted tool runtimes from validated JSON manifests. Workers never run user scripts.
3. **Zero hidden inputs.** Every job pins its runtime digest, canonical protocol hash, curated pseudopotential hashes, and all energy-relevant solver settings.
4. **Permanent negative evidence.** Failed runs, low-moment states, controls, and counter-claims stay indexed in the public store.
5. **No blockchain or tokens.** Compute fairness uses fixed off-chain credits (`vCU`) in an atomic ledger.

## 2. Capability Matrix (Authoritative Scope)

Unimplemented engines and tasks are rejected by schema validation instead of shipping dead enum values.

| Engine ID | Task | Runtime profiles | Drift or verification rule | Milestone |
|---|---|---|---|---|
| `qe-pw` | `scf` | `linux_oci` (M1), `colab_ephemeral` (M3) | Section 8 SCF drift matrix | Milestone 1 |
| `hull-lp` | `convex-hull` | `linux_oci` (M2), `chaos_unikernel` (M3) | Primal-dual KKT certificate + objective drift | Milestone 2 |
| `qe-pw` | `relax`, `vc-relax` | `linux_oci` (M2), `colab_ephemeral` (M3) | Final cell, positions, BFGS, mandatory post-relax `scf` | Milestone 2 |
| `mace-relax` | `screen-relax` | `linux_oci` (M2) | Pinned weights SHA-256 (Tier 0 advisory only) | Milestone 2 |
| `flex-bilayer` | `pairing-sweep` | `linux_oci`, `chaos_unikernel` | Eigenvalue drift matrix | Milestone 3 |
| `qe-projwfc`, `qe-ph` | `pdos`, `phonon-point` | `linux_oci` | Array drift tolerances | Milestone 4 |
| `lean4`, `pyscf`, `lammps`, `openfoam` | Engine tasks | `linux_oci` | Kernel proof or engine drift rules | Milestone 4 |

## 3. Canonical Hashing and Safe Input Rules

All examples below use illustrative hashes. Executable fixtures with verified hashes live in `fixtures/lbnof_v2/`.

### Strict JSON wire format and RFC 8785 JCS

Humans may author YAML files locally.
The `std` edge (`cli` or hub ingestion) converts YAML to strict JSON while rejecting duplicate keys, anchors, aliases, custom tags, non-finite floats, unknown properties (`additionalProperties: false`), depth over 12, and size over 256 KiB.
`crates/core`, container entrypoints, CAS objects, and `chaos_unikernel` workers accept strict canonical JSON only.

To compute a top-level self-ID (`protocol_id`, `workunit_id`, or `claim_revision_id`):

1. Validate all structural invariants (including fractional coordinates wrapped into `[0, 1)` before hashing).
2. Omit only the top-level self-ID field (nested foreign IDs remain intact). Pre-hash canonical manifests (`workunit.json`) never embed their own `workunit_id`. Callers pass `workunit_id` externally (such as `--workunit-id sha256:...`) so the container checks the computed hash.
3. Serialize with RFC 8785 JCS (UTF-16 code-unit key sorting, `-0.0` normalized to `0`, ECMAScript IEEE-754 number formatting).
4. Compute `sha256:<64 lowercase hex>`.

## 4. Protocol and Work-Unit Schemas (`qe-pw` `scf`)

### Protocol object (`protocol.json`)

`protocol_id` is the JCS SHA-256 hash of `protocol.json`, pinning every physics and numerical setting that changes DFT energies or minima:

- `engine` (`"qe-pw"`), `engine_version` (`"7.2"`), and `allowed_runtime_classes` (for example, `["oci_x86_64"]` in Milestone 1, or `["oci_x86_64", "colab_conda_qe72"]` under Milestone 3 cross-runtime policy). Exact executed `runtime_class` and `runtime_digest` live in `evidence.json` and the signed runtime lockfile, so `linux_oci` and `colab_ephemeral` can execute the exact same `workunit_id` without misrepresenting their binaries.
- `functional` (`"PBE"`), `ecutwfc_ry`, `ecutrho_ry`, `conv_thr_ry`
- `occupations`, `smearing`, `degauss_ry`, `energy_definition` (`"qe_etot_smeared_e_minus_ts"` or `"qe_etot_fixed_occ"`)
- `nspin` (`1` or `2`, with noncollinear spin excluded from Milestone 1 to 3)
- `restart_mode` (`"from_scratch"`), `startingwfc` (`"atomic+random"`), `startingpot` (`"atomic"`), `disk_io` (`"low"`), `wf_collect` (`false`)
- `mixing_mode` (`"plain"` or `"local-TF"`), `mixing_beta`, `diagonalization` (`"david"`), `nosym` (`false`), `noinv` (`false`)
- `tot_magnetization_mode` (`"unconstrained"` or fixed numeric value), `nbnd_policy` (`"qe_default"` or explicit count)
- `hubbard_projector` (`"ortho-atomic"`) and `hubbard_terms_by_element`
- `upf_registry_version`, `upf_registry_sha256`, and `upf_by_element`

Same-composition energy comparisons require identical `protocol_id`, `kgrid`, and `kshift`.
Controls may declare their own `control_protocol_id` (for example, narrow smearing or fixed occupations for insulating `NiO`).
Claim validation rejects any manifest where a primary workunit's `protocol_id` differs from `claim.protocol_id` or a control workunit's `protocol_id` differs from its declared `control_protocol_id`.

### Work-Unit Manifest (`workunit.json`, illustrative `qe-pw` `scf`)

```json
{
  "schema_version": "0.3",
  "engine": "qe-pw",
  "task": "scf",
  "protocol_id": "sha256:1111...1111",
  "depends_on": [],
  "resources": {
    "tier": 1,
    "min_cpu": 4,
    "min_ram_gb": 8,
    "device_class": "cpu_only",
    "timeout_s": 3600
  },
  "structure": {
    "formula_canonical": "LaBa2Ni2O5F2",
    "formula_units_per_cell": 1,
    "space_group_expected": "I4/mmm",
    "cell_convention": "row_vectors_angstrom",
    "coord_convention": "fractional_wrapped_0_1",
    "cell_ang": [
      [3.9141814, 0.0, 0.0],
      [0.0, 3.9141814, 0.0],
      [1.9570907, 1.9570907, 11.3259914]
    ],
    "species": [
      {"species": "La", "element": "La", "upf_id": "psl-1.0.0-La-kjpaw", "starting_magnetization": 0.0},
      {"species": "Ba", "element": "Ba", "upf_id": "psl-1.0.0-Ba-kjpaw", "starting_magnetization": 0.0},
      {"species": "Ni1", "element": "Ni", "upf_id": "psl-0.1-Ni-kjpaw", "starting_magnetization": 0.45},
      {"species": "Ni2", "element": "Ni", "upf_id": "psl-0.1-Ni-kjpaw", "starting_magnetization": -0.45},
      {"species": "O", "element": "O", "upf_id": "psl-1.0.0-O-kjpaw", "starting_magnetization": 0.0},
      {"species": "F", "element": "F", "upf_id": "psl-1.0.0-F-kjpaw", "starting_magnetization": 0.0}
    ],
    "sites": [
      {"site_id": "La_1", "species": "La", "frac": [0.5, 0.5, 0.0]},
      {"site_id": "Ba_1", "species": "Ba", "frac": [0.6706136, 0.6706136, 0.6587727]},
      {"site_id": "Ba_2", "species": "Ba", "frac": [0.3293864, 0.3293864, 0.3412273]},
      {"site_id": "Ni_1", "species": "Ni1", "frac": [0.9152773, 0.9152773, 0.1694453]},
      {"site_id": "Ni_2", "species": "Ni2", "frac": [0.0847227, 0.0847227, 0.8305547]},
      {"site_id": "O_1", "species": "O", "frac": [0.0, 0.0, 0.0]},
      {"site_id": "F_1", "species": "F", "frac": [0.7948756, 0.7948756, 0.4102489]},
      {"site_id": "F_2", "species": "F", "frac": [0.2051244, 0.2051244, 0.5897511]},
      {"site_id": "O_2", "species": "O", "frac": [0.4114645, 0.9114645, 0.1770710]},
      {"site_id": "O_3", "species": "O", "frac": [0.9114645, 0.4114645, 0.1770710]},
      {"site_id": "O_4", "species": "O", "frac": [0.5885355, 0.0885355, 0.8229290]},
      {"site_id": "O_5", "species": "O", "frac": [0.0885355, 0.5885355, 0.8229290]}
    ]
  },
  "parameters": {
    "kgrid": [6, 6, 2],
    "kshift": [0, 0, 0],
    "electron_maxstep": 200,
    "tprnfor": true,
    "tstress": true
  }
}
```

### Cross-field invariants

1. `cell_ang` rows form a right-handed basis with positive volume.
2. Every `site_id` is unique and references a declared `species`. Every `species` resolves to a curated `upf_id` matching `protocol.upf_by_element[element]`.
3. Hubbard terms for each `species` derive deterministically from `protocol.hubbard_terms_by_element[element]` (no workunit-level U override).
4. Stoichiometry from `sites` equals `formula_canonical` times `formula_units_per_cell`.
5. Under `nspin: 1`, every `starting_magnetization` must equal `0.0`.
6. Milestone 1 requires `tprnfor: true` and `tstress: true` on all `qe-pw` `scf` jobs.

## 5. Evidence Schema and QE 7.2 Unit Contract (`evidence.json`)

Every `evidence.json` is discriminated by `(engine, task, status)` and carries its own `worker_profile` (`linux_oci`, `colab_ephemeral`, `chaos_unikernel`).

### Exact QE 7.2 source-field and unit mapping

QE 7.2 XML (`data-file-schema.xml`) uses Hartree atomic units, while `pw.out` stdout prints Rydberg units. Mixing these creates a factor-of-two error.

| Quantity | Primary source | Source unit | Exact conversion to `evidence.json` |
|---|---|---|---|
| `e_tot_ev` (`E - TS`) | XML `output/total_energy/etot` | Hartree | `1 Ha = 27.211386245988 eV` |
| `smearing_ts_ev` | XML `output/total_energy/demet` | Hartree | `1 Ha = 27.211386245988 eV` |
| `forces_ev_a` (`nat x 3`) | XML `output/forces` | Hartree/bohr | `1 Ha/bohr = 51.42208619083232 eV/A` |
| `stress_kbar` (`3 x 3`) | XML `output/stress` | Hartree/bohr^3 | `1 Ha/bohr^3 = 294210.15697 kbar` |
| `pressure_kbar` | Derived `+Tr(stress_kbar) / 3` | kbar | Positive under compression |
| `total_magnetization_mu_b` | XML `output/magnetization/total` | `mu_B` | Direct (`1.0`) |
| `absolute_magnetization_mu_b` | XML `output/magnetization/absolute` | `mu_B` | Direct (`1.0`) |
| `site_magnetization_mu_b` | `pw.out` final atomic-sphere block | `mu_B` | Direct, keyed by `site_id` |
| Cross-check `pw.out` energy | `pw.out` final `!    total energy` | Rydberg | `1 Ry = 13.605693122994 eV` (must agree with XML within `1e-5 eV`) |

The parser reads strictly the final converged SCF output block, verifies `output/convergence_info/scf_conv/convergence_achieved == true`, verifies `nat`, `species` list and order, site count, and 3x3 cell (`<= 1e-6 A`) match `workunit.json`, and checks XML versus `pw.out` consistency within `<= 1e-5 eV` (energy), `<= 1e-4 eV/A` (every force component), and `<= 0.01 kbar` (every stress component) before emitting `status: "converged"`.
Under `qe_etot_smeared_e_minus_ts`, `e_tot_ev` is QE `<etot>` (`E - TS`) and `smearing_ts_ev` is QE `<demet>` (`-TS`) with no implicit zero-width extrapolation.

### Discriminated status, execution mode, and artifact rules

Allowed `status` values are `converged`, `failed_convergence`, `invalid_physics`, `timeout`, and `engine_error`.

- `converged`: requires full `observables` (`forces_ev_a` length equals `nat`), `failure_diagnostics: null`, empty `invalid_reasons`, and all four artifact roles (`manifest`, `qe_input`, `qe_xml`, `qe_stdout`).
- `failed_convergence`, `invalid_physics`, `timeout`, `engine_error`: `observables: null`, closed `failure_diagnostics` object (`{last_scf_iter, exit_code, stderr_tail_sha256}`), nonempty structured `invalid_reasons` (`{code, field, threshold, observed}`), and available artifact roles (`manifest` plus any captured `qe_input` or `qe_stdout`).
- `execution_mode: "local"` (offline `calcum run`): `assignment_id: null`, `claim_revision_id: null`, `expires_at: null`, signed by the local hybrid key at `~/.config/calcum/local.key` with UTC `created_at`.
- `execution_mode: "hub_assigned"`: shared workunit leases require a UUID `assignment_id`, `claim_revision_id: null`, and an immutable RFC 3339 `expires_at` equal to the lease's hard deadline (`hard_deadline_at`). Sign the exact timestamp issued by the hub, not the renewable heartbeat expiry (`lease_expires_at`). Evidence belongs to the workunit, so `calcum verify` can reuse it across claims and revisions referencing the same workunit and protocol.
- A converged low-moment SCF stays `status: "converged"` (valid negative evidence) and fails the claim's spin-order assertion.
- Aggregate artifact size per job is capped at `32 MiB` (max `16 MiB` per single artifact). Every signed `evidence.json` is stored in CAS under its external content hash (`evidence_cas_sha256`, never embedded inside the signed JSON bytes).
- Workers record parsed UPF header metadata (`element`, `functional`, `z_valence`, `pseudo_type`, `sha256`) inside `evidence.json`.
- Signing payload and post-quantum hybrid signature: RFC 8785 JCS bytes of `evidence.json` excluding `signature`, signed with **`hybrid_ed25519_mldsa65`** (Ed25519 + NIST FIPS 204 ML-DSA-65, tagged `{sig_alg, ed25519_sig, mldsa65_sig}`), binding `execution_mode`, `workunit_id`, `worker_id` (`wk_<32-hex>` key fingerprint), `worker_profile`, `runtime_class`, `runtime_digest`, `created_at`, and (in `hub_assigned` mode) `assignment_id`, `claim_revision_id`, and `expires_at`.

## 6. Claim Revisions, Typed Assertion AST, and Lifecycles (`claim.json`)

Every claim binds immutable `workunit_id` hashes inside a JCS-hashed `claim_revision_id`.
Work-unit aliases share one flat unique namespace across `primary` and `controls` (duplicate aliases are rejected).
Controls may specify an explicit `control_protocol_id` separate from the primary `protocol_id`.

```json
{
  "schema_version": "0.3",
  "claim_id": "clm-2026-0001",
  "claim_kind": "original_claim",
  "title": "Fixed-geometry PBE+U (55 Ry ortho-atomic) outer-F preference in LaBa2Ni2O5F2",
  "protocol_id": "sha256:1111...1111",
  "workunits": {
    "primary": {
      "outer_f2": {"workunit_id": "sha256:2222...2222"},
      "inner_f_swap": {"workunit_id": "sha256:5555...5555"},
      "eq_f_swap": {"workunit_id": "sha256:6666...6666"}
    },
    "controls": {
      "nio_afm2": {
        "workunit_id": "sha256:7777...7777",
        "control_protocol_id": "sha256:9999...9999",
        "purpose": "4-atom 6x6x6 insulating AFM-II reference for Ni/O UPFs"
      },
      "nio_fm": {
        "workunit_id": "sha256:8888...8888",
        "control_protocol_id": "sha256:9999...9999",
        "purpose": "Matched 4-atom 6x6x6 insulating FM reference for NiO split"
      }
    }
  },
  "assertions": [
    {
      "id": "outer_f2_afm_order",
      "ast": [
        "and",
        [">", "outer_f2.site_magnetization_mu_b.Ni_1", 0.5],
        ["<", "outer_f2.site_magnetization_mu_b.Ni_2", -0.5],
        ["<", ["abs", "outer_f2.total_magnetization_mu_b"], 0.05]
      ]
    },
    {
      "id": "outer_f2_abs_energy",
      "ast": ["<", ["abs", ["-", "outer_f2.e_ev_per_atom", -2301.524493]], 0.001]
    },
    {
      "id": "anion_pref_inner_fixed_geom",
      "ast": [">", ["-", "inner_f_swap.e_ev_per_fu", "outer_f2.e_ev_per_fu"], 1.5]
    },
    {
      "id": "anion_pref_eq_fixed_geom",
      "ast": [">", ["-", "eq_f_swap.e_ev_per_fu", "outer_f2.e_ev_per_fu"], 0.5]
    },
    {
      "id": "ctrl_nio_afm2_spin",
      "ast": [
        "and",
        [">", "nio_afm2.site_magnetization_mu_b.Ni_1", 1.0],
        ["<", "nio_afm2.site_magnetization_mu_b.Ni_2", -1.0],
        ["<", ["abs", "nio_afm2.total_magnetization_mu_b"], 0.05]
      ]
    },
    {
      "id": "ctrl_nio_fm_spin",
      "ast": [
        "and",
        [">", "nio_fm.site_magnetization_mu_b.Ni_1", 1.0],
        [">", "nio_fm.site_magnetization_mu_b.Ni_2", 1.0]
      ]
    },
    {
      "id": "ctrl_nio_afm2_below_fm",
      "ast": ["<", ["-", "nio_afm2.e_ev_per_atom", "nio_fm.e_ev_per_atom"], 0.0]
    }
  ]
}
```

### Typed AST, deterministic errors, and external oracle schema

Supported AST operators are strictly typed: `-` (same physical dimension only), `abs`, `<`, `<=`, `>`, `>=`, `and`, `or`.
Arbitrary `*` and `/` are excluded from v0.4 so intermediate dimensions stay closed and checkable.
Any missing, null, or non-finite operand, float overflow, or dimension mismatch returns a deterministic `EvalError` and routes the claim to `needs_diagnosis` (never silent `false`).
Energy subtraction checks identical stoichiometry and matching `protocol_id`, `kgrid`, and `kshift`.

Every assertion evaluates over the full replicated evidence set using conservative tolerance propagation (`margin = sum(|tol_i|)` over leaf operands).
An assertion passes only if every valid quorum member passes by more than `margin`. Borderline results enter `needs_diagnosis`.

External reference checks use a JCS-hashed `oracle.json` (`oracle_id`, `provenance`, and typed `checks` entries `{id, kind: "numeric_interval" | "boolean_true", expr, min, max, unit, source_ref}`).
Every `calcum verify` run emits a canonical `evaluation_record.json` listing all evaluated `evidence_id`s, pairwise field deltas, tolerance margins, assertion and oracle results, and final state.

### Separated compute and review lifecycles

- **Compute state (deterministic):** `draft` -> `gated` -> `running` -> `replicated_alpha` | `failed_assertions` | `needs_diagnosis`.
- **Review state (`original_claim`):** `unreviewed` -> `audited` | `contested` | `refuted` | `withdrawn`.
- **Paper-audit state (`paper_audit`):** `transcription_unverified` -> `not_assessable_missing_inputs` | `reproduced_under_protocol` | `not_reproduced_under_protocol` | `contested`.

## 7. Security Model and Worker Profiles

1. **Signatures prove key attribution only.** They do not prove honest execution inside a container or VM.
2. **Allowlisted alpha in Milestone 3.** Operator diversity comes from manual allowlisting and revocation, not IP prefixes.
3. **Trusted coordinator and broker.** The coordinator is trusted for TLS, scheduling, credits, and server-side Tier 0 gating. Scientific truth rests on downloadable raw artifacts and local re-execution.
4. **CPU-only through Milestone 3.** GPU jobs stay disabled until a separate GPU isolation spec passes review.

Three worker profiles operate with strict trust labels:

1. **`linux_oci` (`allowlisted_oci`):** Rootless `podman` only (Milestone 1 to 3), `--network=none`, `--read-only`, `--cap-drop=ALL`, `--security-opt=no-new-privileges`, restrictive seccomp, `noexec,nosuid,nodev` `tmpfs`, cgroup v2 caps with full `SIGKILL`. Host synthesizes `status: "timeout"` bundles and reads `/out` via `openat` + `O_NOFOLLOW` + regular-file checks + streaming byte caps.
2. **`colab_ephemeral` (`ephemeral_colab`):** Ephemeral Colab VM running pinned `conda` `qe=7.2` under explicit `runtime_class: "colab_conda_qe72"` (never claiming the OCI digest). For `qe-pw`, Colab results must pair with one `linux_oci` worker to reach `replicated_alpha`.
3. **`chaos_unikernel` (`hardware_isolated_anchor`):** chaOS Ring-0 Rust PVH ELF on `proxcluster01` running strictly `no_std` pure-Rust solvers (Milestone 3: `hull-lp`, `flex-bilayer`) and untrusted JSON/AST/drift parsing. A trusted Linux host broker handles HTTPS/TLS to the hub and holds long-term Ed25519 keys outside the VM. Anchor verdicts never count as a second `qe-pw` compute vote.

### Curated UPF registry

Volunteer workers accept only UPFs in a hub-signed `upf_registry.json` whose SHA-256 hashes come from verified upstream checksum lists (PSlibrary / SSSP) before signing.

## 8. Deterministic Drift Comparator and Canaries (`qe-pw` `scf`)

The comparator checks every field simultaneously after schema and artifact verification:

| Field | Required match rule |
|---|---|
| `engine`, `task`, `status`, `nat`, `formula_units_per_cell`, `scf_converged`, species order | Exact match |
| `invalid_reasons` | Exact match on set of `(code, field, threshold)` (ignoring host diagnostics) |
| `e_ev_per_atom` | `<= 1.0e-4 eV/atom` |
| `e_tot_ev` and `smearing_ts_ev` | `<= 1.0e-4 * nat eV` |
| `e_ev_per_fu` | `<= 1.0e-4 * nat / n_fu eV/f.u.` |
| `forces_ev_a` (every atom component) and `max_force_component_ev_a` | `<= 0.01 eV/A` |
| `stress_kbar` (every 3x3 element) and `pressure_kbar` | `<= 0.5 kbar` |
| `total_magnetization_mu_b`, `absolute_magnetization_mu_b`, `site_magnetization_mu_b` (every site) | `<= 0.05 mu_B` |

### Quorum settlement and hidden canaries

1. Two distinct allowlisted operators run each work-unit. On clean match, `quorum_set` contains both `evidence_id`s (sorted canonically by `evidence_id` for arrival-order independence).
2. On mismatch, a third distinct operator runs as tie-breaker. If all three pairs pass tolerance, `quorum_set` contains all three `evidence_id`s. If exactly one pair matches within tolerance, that pair forms `quorum_set`. If overlapping non-transitive pairs match (A-B and B-C pass, A-C fails) or all three disagree, the work-unit enters `needs_diagnosis`.
3. Workers are never penalized solely for dissent. A private trusted anchor pool adjudicates disagreements and rotating undisclosed canary variants (maintained privately, refreshed on runtime updates, injected unpredictably, never exposed on public endpoints). A failed canary quarantines the worker and triggers hub-funded lookback re-verification of its recent unsettled or unanchored jobs.

## 9. Fixed-Price Balanced Credit Ledger (`vCU`)

1. Authors hold accounts in `accounts` (separate from `operators`). Submitting a job escrows **`3.0x`** the fixed coordinator price (covering up to 3 valid `1.0x` worker payouts on tie-break).
2. On clean 2-of-2 replication, `1.0x` refunds automatically to the author account. On 2-of-3 tie-break where the dissenting worker ran honestly (valid schema/convergence, no canary fail), all three valid runs can settle within the `3.0x` escrow without deficit.
3. Failed convergence and `invalid_physics` (valid solver execution, not schema fraud) earn `1.0x` after anchor confirmation. Timeouts, crashes, and malformed uploads earn `0`.
4. Platform reserves fund hidden canaries and anchor lookback audits. No automatic starter faucet exists.

## 10. Phased Roadmap

1. **Milestone 1 (Local `qe-pw` `scf` vertical slice, 7 to 10 days):** `crates/core` (`no_std + alloc`), `crates/cli`, RFC 8785 JCS canonicalizer, curated UPF registry, pinned x86_64 `qe-7.2` Podman OCI image, local CAS, XML Hartree/Ry parser, typed AST, drift comparator, and two-machine x86_64 acceptance test on the same OCI digest.
2. **Milestone 2 (Hulls, relaxations, BVS, render, and MCP, 2 to 3 weeks):** Full `hull-lp` schema + certifying `no_std` simplex, versioned BVS registry, `relax`/`vc-relax` with mandatory post-relax `scf`, pinned `mace-relax`, `calcum render`, and Rust `mcp` server.
3. **Milestone 3 (Allowlisted alpha + Git Science CI + chaOS broker, 3 to 4 weeks):** Rust `hub` (TLS, Postgres, S3 CAS, async Science CI outbox, read-only `refs/calcum/evidence/` refs, balanced `3.0x` `vCU` ledger), `worker-oci`, `worker-colab`, `chaos-unikernel` via trusted Linux host broker, and private canary lifecycle.
4. **Milestone 4 (Open hub, trusted audit runners, and extra engines, later):** Web forensics UI, authenticated trusted cross-vendor audit runners, counter-claim adjudication, `qe-projwfc`, `qe-ph`, `lean4`, `pyscf`, `lammps`, `openfoam`, and GPU isolation research.

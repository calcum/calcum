# Calcum Milestone 1 Implementation Blueprint (v0.3)

Milestone 1 delivers a strictly scoped, executable offline Rust vertical slice for `qe-pw` (`scf`) only.
`hull-lp`, BVS, `relax`/`vc-relax`, `mace-relax`, `render`, and `mcp` move cleanly to Milestone 2 so every Milestone 1 component has one complete schema and one independent oracle.

Milestone 1 spans three small repositories from [PLAN.md](PLAN.md) Section 6: `calcum` (Rust core + CLI + schemas), `calcum-runtimes` (`qe-7.2` OCI image + seccomp), and `calcum-registry` (signed `upf_registry.json` + `fixtures/lbnof_v2/` + `oracle.json`).

## 1. Crate Graph, MSRV, and `no_std` Boundary (`calcum` repo)

Workspace MSRV is `rust-version = "1.85"`. The first commit of Milestone 1 pins exact crate versions and features in `Cargo.toml` and commits `Cargo.lock` before feature work begins.

| Crate | Target mode | Key dependencies (pinned features) | Responsibilities |
|---|---|---|---|
| `crates/core` | `no_std + alloc` | `serde` (`alloc`), `serde_json` (`alloc`), `sha2` (no default), `ed25519-dalek` (`alloc`), `fips204` (`no_std`, NIST ML-DSA-65), `roxmltree` (no default), `ryu` (no default), `libm` | Dedicated RFC 8785 JCS writer (UTF-16 key sort + ECMAScript float serializer), content hashing, hybrid `Ed25519 + ML-DSA-65` signing/verification, struct invariant checks, typed AST evaluator, drift comparator, `pw.in` generator, QE 7.2 XML (Hartree) and stdout (Ry) parser |
| `crates/cli` | `std` | `core`, `clap`, `moyo`, `serde_yaml_ng`, `jsonschema` | Safe YAML-to-JSON conversion, JSON Schema 2020-12 edge check, local CAS, rootless `podman` runner, host-side timeout synthesis, safe `openat` `/out` ingestion, `validate`, `run`, `compare`, `verify` |

### Strict JSON-only boundary and JCS correctness

`crates/cli` validates YAML safely (rejecting duplicate keys, anchors, aliases, custom tags, `NaN`/`Inf`, depth > 12, size > 256 KiB), checks JSON Schema 2020-12, and writes canonical `/in/workunit.json`.
`crates/core` and the container entrypoint parse strict JSON only.

Because generic `serde_json` + `ryu` does not satisfy RFC 8785, `crates/core/src/jcs.rs` implements explicit UTF-16 code-unit sorting and ECMAScript number formatting verified against the official RFC 8785 test vectors plus adversarial Unicode and boundary-float tests.

## 2. Pinned `qe-7.2` Podman OCI Image (`containers/qe-7.2/Containerfile`)

Forgejo CI on `git04` builds and signs one immutable `linux/amd64` OCI image digest locked in `registry/containers.lock.json`.

1. **Base layer:** pinned Debian slim `amd64` digest, OpenMPI, OpenBLAS (`OPENBLAS_NUM_THREADS=1`, `OMP_NUM_THREADS=1`), and Quantum ESPRESSO `7.2` (`pw.x`).
2. **Embedded Rust entry (`x86_64-unknown-linux-gnu`):** Rust binary `calcum-entry` (linking `crates/core`, compiled against the same Debian `glibc` base stage) reads pre-hash canonical `/in/workunit.json`, verifies its JCS hash against the `--workunit-id` CLI argument, checks all invariants, generates `/out/pw.in`, runs `pw.x`, parses XML and stdout (checking energy, force, and stress cross-file tolerances), and writes unsigned `/out/evidence.json` (`execution_mode: "local"` in Milestone 1).
3. **Host signing and safe `/out` ingestion:** the host never mounts any signing key into the container. After container exit (or `podman kill --signal SIGKILL` on timeout), the host reads `/out` using descriptor-relative `openat` + `O_NOFOLLOW` + regular-file checks + streaming limits (`32 MiB` aggregate, `16 MiB` per file), synthesizes `status: "timeout"` if killed, stores all artifacts into local CAS, signs the `execution_mode: "local"` JCS bytes with hybrid `Ed25519 + ML-DSA-65` using `~/.config/calcum/local.key` (`assignment_id: null`, `claim_revision_id: null`, `expires_at: null`, UTC `created_at`), and stores signed `evidence.json` in CAS under external hash `evidence_cas_sha256`.

## 3. Curated UPF Registry Bootstrap (`registry/upf_registry.json`)

Milestone 1 never uses blind trust-on-first-use downloads.
The five PAW UPF SHA-256 hashes (`La`, `Ba`, `Ni`, `O`, `F` from PSlibrary) are verified against upstream published checksums (PSlibrary / SSSP manifest) and locked into a signed `registry/upf_registry.json` containing `upf_id`, `element`, `filename`, `sha256`, `functional`, `pseudo_type`, `z_valence`, `license`, and mirror URLs.

## 4. Independent Acceptance Fixtures (`fixtures/lbnof_v2/`)

All Milestone 1 fixtures use ONE consistent geometry family (the `PBE+U`-relaxed `I4/mmm` cell from `v4_lbnof_pbeu_vcrelax_zmodes.json`, `a = 3.9141814 A`, `c = 22.6519829 A`) and two complete frozen protocols (including explicit `restart_mode`, `startingwfc`, `startingpot`, `mixing_mode`, `mixing_beta`, `diagonalization`, `nosym`, `noinv`, and `nbnd_policy`).

To avoid circular self-validation, `fixtures/lbnof_v2/oracle.json` is built **independently of `calcum`**:
- `lbnof_outer_f2` and `lbnof_inner_f_swap` already have independent upstream references from `/home/sub/repos/superconductor` (`v4_lbnof_pbeu_vcrelax_zmodes.json`).
- `lbnof_eq_f_swap`, `ctrl_nio_afm2`, and `ctrl_nio_fm` are run once directly with stock upstream `pw.x` (outside `calcum-entry`, using plain hand-checked `pw.in` files) before Milestone 1 verification begins, archiving all five raw `data-file-schema.xml` and `pw.out` bundles under `fixtures/lbnof_v2/golden_parser/` with a SHA-256 provenance manifest and locking numeric intervals in `oracle.json`.

| Fixture file | Protocol | Geometry and source | Normative oracle (`oracle.json`) |
|---|---|---|---|
| `protocols/qe72_pbeu_55ry_ortho.json` | Primary | Complete frozen `55/440 Ry`, `U_Ni=4 eV`, `ortho-atomic`, `degauss=0.015 Ry` | JCS-hashed canonical protocol |
| `protocols/qe72_pbeu_55ry_insul.json` | Control | Complete frozen `55/440 Ry`, `U_Ni=4 eV`, insulating `degauss=0.005 Ry` | Control protocol for `NiO` |
| `workunits/lbnof_outer_f2.json` | Primary | `PBE+U`-relaxed `I4/mmm`, `6x6x2` | `-2301.524493 +/- 0.001 eV/at`, `|m_Ni| = 1.59 +/- 0.05 mu_B` (tested in `outer_f2_abs_energy`) |
| `workunits/lbnof_inner_f_swap.json` | Primary | Exact same-geometry inner-O/outer-F swap, `6x6x2` | `+2.216427 +/- 0.003 eV/f.u.` above `outer_f2` (tested in `anion_pref_inner_fixed_geom`) |
| `workunits/lbnof_eq_f_swap.json` | Primary | Exact same-geometry equatorial-O/outer-F swap, `6x6x2` | Independent stock `pw.x` interval locked in `oracle.json` (tested in `anion_pref_eq_fixed_geom`) |
| `workunits/ctrl_nio_afm2.json` | Control | 4-atom rhombohedral `NiO` AFM-II, `6x6x6` | Independent stock `pw.x` interval + AFM-II spin assertions |
| `workunits/ctrl_nio_fm.json` | Control | Identical 4-atom rhombohedral `NiO` FM, `6x6x6` | Independent stock `pw.x` interval + FM spin assertions, with AFM-II strictly below FM (`< 0.0 eV/at` plus oracle interval) |
| `claims/lbnof_fixed_geom_order.json` | Primary + Control | 5 workunits + 7 typed assertions covering all 5 fixtures | Emits `evaluation_record.json` matching `oracle.json` |

## 5. Required Golden Test Suite (`tests/`)

1. **`jcs_golden`:** official RFC 8785 test vectors, UTF-16 key ordering, `-0.0`, and boundary float round trips.
2. **`yaml_and_schema_security`:** rejects duplicate keys, anchors, aliases, tags, `NaN`/`Inf`, unknown fields, path traversal, and oversized manifests.
3. **`qe_input_golden`:** verifies exact `pw.in` generation (`ntyp`, `Ni1`/`Ni2` species order, `starting_magnetization(i)`, `tprnfor=.true.`, `tstress=.true.`, explicit restart/wfc/mixing/diag flags, `HUBBARD (ortho-atomic)`).
4. **`qe_parser_golden`:** parses all five vendored `data-file-schema.xml` (Hartree / Hartree-per-bohr / Hartree-per-bohr^3) and `pw.out` (Ry / Ry-per-bohr / kbar / atomic-sphere moments), plus adversarial fixtures testing mismatched final SCF states, wrong species order, and XML/stdout force or stress divergence.
5. **`ast_and_drift`:** tests typed AST evaluation, `EvalError` on null/overflow/unit mismatch, conservative tolerance propagation, all-3-match and non-transitive triple quorum routing, `evaluation_record.json` output, and host timeout bundle synthesis.
6. **`safe_out_ingestion`:** proves symlinks, hard links, oversized files, and aggregate > 32 MiB outputs are rejected without path races.
7. **`no_std_typecheck_gate`:** CI runs `cargo check --target x86_64-unknown-none -p calcum-core` against committed `Cargo.lock` (verifying library `no_std` compilation only, not PVH boot).

## 6. Milestone 1 Exit Criteria (7 to 10 Days)

1. Forgejo CI passes all 7 test groups, passes `no_std` check on `crates/core`, and publishes the signed `linux/amd64` `qe-7.2` OCI digest.
2. Machine A (`x86_64` CPU host 1) runs `calcum run` on all 5 SCF fixtures using that exact OCI digest via rootless `podman`.
3. Machine B (distinct `x86_64` CPU model/SIMD host 2) runs the exact same 5 fixtures using the **exact same OCI digest** (never a different BLAS build).
4. `calcum compare` passes `SPEC.md` Section 8 tolerances across Machine A and Machine B on all 5 pairs.
5. `calcum verify fixtures/lbnof_v2/claims/lbnof_fixed_geom_order.json --oracle fixtures/lbnof_v2/oracle.json` passes all assertions.

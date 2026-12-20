# Calcum Milestone 1 Implementation Blueprint (v0.2)

Milestone 1 delivers a strictly scoped, executable offline Rust vertical slice for `qe-pw` (`scf`) only.
`hull-lp`, BVS, `relax`/`vc-relax`, `mace-relax`, `render`, and `mcp` move cleanly to Milestone 2 so every Milestone 1 component has one complete schema and one consistent oracle.

## 1. Crate Graph and `no_std` Boundary

| Crate | Target mode | Key dependencies (pinned features) | Responsibilities |
|---|---|---|---|
| `crates/core` | `no_std + alloc` | `serde` (`alloc`), `serde_json` (`alloc`), `sha2` (no default), `ed25519-dalek` (`alloc`), `roxmltree` (no default), `ryu` (no default), `libm` | Dedicated RFC 8785 JCS writer (UTF-16 key sort + ECMAScript float serializer), content hashing, struct invariant checks, typed AST evaluator, drift comparator, `pw.in` generator, QE 7.2 XML (Hartree) and stdout (Ry) parser |
| `crates/cli` | `std` | `core`, `clap`, `moyo`, `serde_yaml_ng`, `jsonschema` | Safe YAML-to-JSON conversion, JSON Schema 2020-12 edge check, local CAS, rootless `podman` runner, host-side timeout synthesis, safe `openat` `/out` ingestion, `validate`, `run`, `compare`, `verify` |

### Strict JSON-only boundary and JCS correctness

`crates/cli` validates YAML safely (rejecting duplicate keys, anchors, aliases, custom tags, `NaN`/`Inf`, depth > 12, size > 256 KiB), checks JSON Schema 2020-12, and writes canonical `/in/workunit.json`.
`crates/core` and the container entrypoint parse strict JSON only.

Because generic `serde_json` + `ryu` does not satisfy RFC 8785, `crates/core/src/jcs.rs` implements explicit UTF-16 code-unit sorting and ECMAScript number formatting verified against the official RFC 8785 test vectors plus adversarial Unicode and boundary-float tests.

## 2. Pinned `qe-7.2` Podman OCI Image (`containers/qe-7.2/Containerfile`)

Forgejo CI on `git04` builds and signs one immutable `linux/amd64` OCI image digest locked in `registry/containers.lock.json`.

1. **Base layer:** pinned Debian slim `amd64` digest, OpenMPI, OpenBLAS (`OPENBLAS_NUM_THREADS=1`, `OMP_NUM_THREADS=1`), and Quantum ESPRESSO `7.2` (`pw.x`).
2. **Embedded static entry:** static musl binary `calcum-entry` (linking `crates/core`) reads `/in/workunit.json`, revalidates `workunit_id` and invariants, generates `/out/pw.in`, runs `pw.x`, parses XML and stdout, and writes unsigned `/out/evidence.json`.
3. **Host signing and safe `/out` ingestion:** the host never mounts any signing key into the container. After container exit (or `podman kill --signal SIGKILL` on timeout), the host reads `/out` using descriptor-relative `openat` + `O_NOFOLLOW` + regular-file checks + streaming limits (`32 MiB` aggregate, `16 MiB` per file), synthesizes `status: "timeout"` if killed, stores all artifacts plus signed `evidence.json` into local CAS, and signs the JCS bytes on the host.

## 3. Curated UPF Registry Bootstrap (`registry/upf_registry.json`)

Milestone 1 never uses blind trust-on-first-use downloads.
The five PAW UPF SHA-256 hashes (`La`, `Ba`, `Ni`, `O`, `F` from PSlibrary) are verified against upstream published checksums (PSlibrary / SSSP manifest) and locked into a signed `registry/upf_registry.json` containing `upf_id`, `element`, `filename`, `sha256`, `functional`, `pseudo_type`, `z_valence`, `license`, and mirror URLs.

## 4. Self-Consistent Acceptance Fixtures (`fixtures/lbnof_v2/`)

All Milestone 1 fixtures use ONE consistent geometry family (the `PBE+U`-relaxed `I4/mmm` cell from `v4_lbnof_pbeu_vcrelax_zmodes.json`, `a = 3.9141814 A`, `c = 22.6519829 A`) and two explicit protocols:

| Fixture file | Protocol | Geometry and source | Normative oracle |
|---|---|---|---|
| `protocols/qe72_pbeu_55ry_ortho.json` | Primary | `55/440 Ry`, `U_Ni=4 eV`, `ortho-atomic`, `degauss=0.015 Ry` | JCS-hashed canonical protocol |
| `protocols/qe72_pbeu_55ry_insul.json` | Control | Same UPFs and `U_Ni=4 eV`, insulating `degauss=0.005 Ry` | Control protocol for `NiO` |
| `workunits/lbnof_outer_f2.json` | Primary | `PBE+U`-relaxed `I4/mmm`, `6x6x2` | `-27618.293916 eV` (`-2301.524493 eV/at`, `|m_Ni|=1.59 mu_B`) |
| `workunits/lbnof_inner_f_swap.json` | Primary | Exact same-geometry inner-O/outer-F swap, `6x6x2` | `-27616.077489 eV` (`+2.216427 eV/f.u.` above `outer_f2`) |
| `workunits/lbnof_eq_f_swap.json` | Primary | Exact same-geometry equatorial-O/outer-F swap, `6x6x2` | Established by pinned `qe-7.2` golden run + locked in `oracle.json` |
| `workunits/ctrl_nio_afm2.json` | Control | 4-atom rhombohedral `NiO` AFM-II, `6x6x6` | Established by pinned `qe-7.2` golden run (replaces mixed-grid historical `-61.42`) |
| `workunits/ctrl_nio_fm.json` | Control | Identical 4-atom rhombohedral `NiO` FM, `6x6x6` | `ctrl_nio_afm2` strictly lower than `ctrl_nio_fm` with verified spin orders |
| `claims/lbnof_fixed_geom_order.json` | Primary + Control | 5 workunits + 5 typed assertions (including total magnetization) | Verified against machine-readable `oracle.json` |

Raw `data-file-schema.xml` and `pw.out` artifacts from one trusted reference execution of `lbnof_outer_f2` and `ctrl_nio_afm2` are vendored under `fixtures/lbnof_v2/golden_parser/` with SHA-256 provenance manifests.

## 5. Required Golden Test Suite (`tests/`)

1. **`jcs_golden`:** official RFC 8785 test vectors, UTF-16 key ordering, `-0.0`, and boundary float round trips.
2. **`yaml_and_schema_security`:** rejects duplicate keys, anchors, aliases, tags, `NaN`/`Inf`, unknown fields, path traversal, and oversized manifests.
3. **`qe_input_golden`:** verifies exact `pw.in` generation (`ntyp`, `Ni1`/`Ni2` species order, `starting_magnetization(i)`, `tprnfor=.true.`, `tstress=.true.`, explicit mixing/diag flags, `HUBBARD (ortho-atomic)`).
4. **`qe_parser_golden`:** parses vendored `data-file-schema.xml` (Hartree / Hartree-per-bohr / Hartree-per-bohr^3) and `pw.out` (Ry / Ry-per-bohr / kbar / atomic-sphere moments), proving XML/stdout agreement and catching factor-of-two unit bugs.
5. **`ast_and_drift`:** tests typed AST evaluation, conservative tolerance propagation, non-transitive triple routing to `needs_diagnosis`, and host timeout bundle synthesis.
6. **`safe_out_ingestion`:** proves symlinks, hard links, oversized files, and aggregate > 32 MiB outputs are rejected without path races.
7. **`no_std_typecheck_gate`:** CI runs `cargo check --target x86_64-unknown-none -p core` (explicitly verifying library `no_std` compilation only, not PVH boot).

## 6. Milestone 1 Exit Criteria (7 to 10 Days)

1. Forgejo CI passes all 7 test groups, passes `no_std` check on `crates/core`, and publishes the signed `linux/amd64` `qe-7.2` OCI digest.
2. Machine A (`x86_64` CPU host 1) runs `calcum run` on all 5 SCF fixtures using that exact OCI digest via rootless `podman`.
3. Machine B (distinct `x86_64` CPU model/SIMD host 2) runs the exact same 5 fixtures using the **exact same OCI digest** (never a different BLAS build).
4. `calcum compare` passes `SPEC.md` Section 8 tolerances across Machine A and Machine B on all 5 pairs.
5. `calcum verify fixtures/lbnof_v2/claims/lbnof_fixed_geom_order.json --oracle fixtures/lbnof_v2/oracle.json` passes all assertions.

# Calcum

Open, first-principles scientific verification platform (`https://calcum.org`).

- Primary forge and CI: `https://git.exil.es/calcum/calcum`
- Community read-only mirror: `https://github.com/calcum/calcum`
- License: `MITNC-1.1` (`LicenseRef-MITNC-1.1`). See [LICENSE](LICENSE).

## Workspace Crates

- `crates/core` (`#![no_std]` + `alloc`): RFC 8785 JCS hashing, hybrid `Ed25519 + ML-DSA-65` signatures, Quantum ESPRESSO 7.2 input generator and Hartree/Rydberg cross-checking parser, arrival-order-independent drift quorum, and typed claim AST evaluator. Builds for both Linux and bare-metal `x86_64-unknown-none` (`chaOS`).
- `crates/entry`: Sandboxed solver entrypoint executed inside `bubblewrap` (`bwrap`).
- `crates/cli`: `calcum` command-line tool (`keygen`, `hash`, `validate`, `gen-input`, `parse-qe`, `install-runtime`, `run`, `compare`, `verify`).

## Local trust and verification

Install into a new prefix with `calcum install-runtime --lock lock.json --lock-sha256 sha256:<hex>`.
Obtain the SHA-256 of the exact lock bytes independently from the runtime maintainer.
The installer checks every archive before offline installation and records a sealed-tree
receipt under `~/.cache/calcum/receipts` for the installing user. For a shared installation,
pass the same `--env-dir` and `--runtime-receipt /etc/calcum-worker/qe-7.2.receipt` to
`install-runtime` and `run`. Keep the receipt outside the prefix in a trusted, traversable
directory. The shared receipt binds the canonical prefix path, lock digest, and tree hash.
The installer creates missing shared receipt directories as 0755 and publishes the
receipt atomically as 0644. It must be owned by root or the running user with no
group or world write access.
`--runtime direct` is for trusted ephemeral machines, not a security sandbox.

`calcum keygen` loads or creates the same identity as local `run` and prints its public key.
Generation requires a private directory (0700, key 0600). Existing keys must be regular
files owned by root or the running user with no group or world access. Both `compare` and `verify` require
`--worker-keys workers.json`: a trusted JSON array of records with `operator_id`,
`worker_profile` (`linux_bwrap` or `colab_ephemeral`), and `public_key` (the complete
public key object printed by `keygen`). An optional `worker_id` must match the key.
Supply evidence for each alias, e.g. `--evidence A=one.json --evidence A=two.json`.
Aliases of one workunit share a single quorum of two or three distinct operators.
The winning quorum must include a Linux worker. Use `--cas-dir ./local_cas` to check
the actual artifact bytes and compare manifest compositions and k-meshes. Without it,
verification authenticates signed descriptors but cannot check their underlying files.

`run` defaults to local execution. For a hub lease pass `--execution-mode hub_assigned`
with `--assignment-id <UUID>` and `--expires-at <RFC3339>` (the exact immutable hard deadline).
Shared workunit evidence signs `claim_revision_id: null`; `--claim-revision-id` is rejected.
Hub runs require an existing key, e.g. `--key-file %d/local.key` with systemd `LoadCredential`.
Only hub runs accept a root:root 0440 credential whose POSIX ACL grants read access
only to root and the service UID. The apparent group read bit is the ACL mask.

## Independent Upstream Notice & Citations

Calcum is an independent open-source project and is **not affiliated with or endorsed by the Quantum ESPRESSO Foundation**. Calcum does not redistribute Quantum ESPRESSO binaries or PSlibrary pseudopotential files; `calcum install-runtime` installs upstream `conda-forge` packages verified by SHA-256 lockfiles, and UPF files are fetched from upstream `pseudopotentials.quantum-espresso.org`.

Any scientific publication or public claim verified with Quantum ESPRESSO must cite:

- P. Giannozzi et al., *J. Phys.: Condens. Matter* **21**, 395502 (2009)
- P. Giannozzi et al., *J. Phys.: Condens. Matter* **29**, 465901 (2017)
- P. Giannozzi et al., *J. Chem. Phys.* **152**, 154105 (2020) (when using GPU builds)

and state the exact `.UPF` filenames and hashes recorded in `evidence.json`.

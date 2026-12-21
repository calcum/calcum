# Calcum

Open, first-principles scientific verification platform (`https://calcum.org`).

- Primary forge and CI: `https://git.exil.es/calcum/calcum`
- Community read-only mirror: `https://github.com/calcum/calcum`
- License: dual-licensed under `MIT OR Apache-2.0`.

## Workspace Crates

- `crates/core` (`#![no_std]` + `alloc`): RFC 8785 JCS hashing, hybrid `Ed25519 + ML-DSA-65` signatures, Quantum ESPRESSO 7.2 input generator and Hartree/Rydberg cross-checking parser, arrival-order-independent drift quorum, and typed claim AST evaluator. Builds for both Linux and bare-metal `x86_64-unknown-none` (`chaOS`).
- `crates/entry`: Sandboxed solver entrypoint executed inside `bubblewrap` (`bwrap`).
- `crates/cli`: `calcum` command-line tool (`keygen`, `hash`, `validate`, `gen-input`, `parse-qe`, `install-runtime`, `run`, `compare`, `verify`).

## Independent Upstream Notice & Citations

Calcum is an independent open-source project and is **not affiliated with or endorsed by the Quantum ESPRESSO Foundation**. Calcum does not redistribute Quantum ESPRESSO binaries or PSlibrary pseudopotential files; `calcum install-runtime` installs upstream `conda-forge` packages verified by SHA-256 lockfiles, and UPF files are fetched from upstream `pseudopotentials.quantum-espresso.org`.

Any scientific publication or public claim verified with Quantum ESPRESSO must cite:

- P. Giannozzi et al., *J. Phys.: Condens. Matter* **21**, 395502 (2009)
- P. Giannozzi et al., *J. Phys.: Condens. Matter* **29**, 465901 (2017)
- P. Giannozzi et al., *J. Chem. Phys.* **152**, 154105 (2020) (when using GPU builds)

and state the exact `.UPF` filenames and hashes recorded in `evidence.json`.

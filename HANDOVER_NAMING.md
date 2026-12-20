# Agent Handover: Project Naming and Free Domain Search

> **Resolved (2026-12-20):** Selected **Calcum** (`calcum`, `calcum.org`, `calcum.at`, `calcum.eu`, `crates.io/crates/calcum`, `github.com/calcum`).

Use this handover to find a distinct project name and an available, non-premium domain for our open first-principles science platform.

## 1. Project Context

Read these files if you have local access to `/home/sub/repos/firstprincipal`:

- `/home/sub/repos/firstprincipal/PLAN.md`
- `/home/sub/repos/firstprincipal/SPEC.md`
- `/home/sub/repos/firstprincipal/DESIGN_HUB.md`
- `/home/sub/repos/firstprincipal/DESIGN_WORKERS.md`

Short summary (for remote or standalone agents):

- **What it is:** An open-source, Rust-first platform for first-principles scientific research, distributed volunteer verification (like SETI@home and Folding@home), and speedrun-style public forensics on both new independent claims and published papers.
- **How it works:** Wraps pinned open-source solvers (Quantum ESPRESSO, MACE, Lean 4, PySCF) plus pure-Rust solvers on Linux rootless OCI, Google Colab, and `chaOS` Ring-0 unikernels. Every public claim requires downloadable raw inputs, tolerance-checked replication, and hostile cross-vendor LLM audits.
- **Mission:** Let independent researchers and AI agents do verified science without academic `.edu` gatekeeping, while exposing fake or unreproducible papers with raw data.

## 2. Naming Criteria

- **Length and shape:** One word (or two short joined words), 4 to 11 letters, easy to pronounce and spell in English.
- **Technical fit:** Works cleanly as a CLI binary name (lowercase, no hyphens preferred), Rust workspace/crate name, GitHub org, and domain.
- **Tone:** Serious engineering, first-principles physics/math, falsification, assaying, or distributed verification.
- **Avoid:** Crypto/Web3 words (`chain`, `dao`, `coin`, `token`), generic AI buzzwords (`ai`, `gpt`, `bot`, `agent`, `labs`), and academic clichés (`journal`, `academy`, `scholar`).

## 3. Ruled-Out Names (Do Not Re-Suggest)

These names already collide with science, AI, or major software projects:

- `firstprincipal`, `firstprinciples`
- `Nullius` (`nulliuslabs.com`, Lean 4 AI science verification)
- `ProofGrid` (`System-2-Labs` reasoning benchmark)
- `Arche`, `Elenchus`, `Kriterion` (existing AI verification papers/companies)
- `AbInitio`, `Bedrock`, `Radix` (major software platforms)

## 4. Seed Candidates to Check First (Plus Fresh Ideas)

Check these four seed candidates first (already clear in initial science/AI web checks, not yet checked for domains or `crates.io`):

1. `Cupel` (metallurgy vessel that burns away impurities until only pure metal survives)
2. `EigenGrid` (physics plus distributed compute grid)
3. `Falsum` (Popperian falsification)
4. `SolveGrid` (plain-English distributed solver grid)

Generate 10 to 15 additional fresh candidates matching Section 2, then filter to the top 8 to 10 verified finalists.

## 5. Required Verification Checks (No Guessing)

Run live checks for every finalist. Never claim a domain or crate is free without checking it:

1. **Live domain availability (RDAP, WHOIS, or registrar check):** Check `.org`, `.rs`, `.dev`, `.science`, `.net`, and `.com` (in that priority order; `.rs` and `.org` fit our Rust-first open-science focus). Flag parked or aftermarket "premium" domains as taken.
2. **Rust `crates.io` check:** Query `https://crates.io/api/v1/crates/<name>` (HTTP 404 = free).
3. **GitHub org and repo check:** Check `https://github.com/<name>` and search GitHub for active projects using that name.
4. **CLI binary and package conflict check:** Verify no major Linux, Homebrew, Cargo, or PyPI CLI tool already uses the exact binary name.
5. **Web collision check:** Search for any science, physics, compute, or AI project using the name.

## 6. Deliverable Format

Return your result in three parts:

1. **Ranked finalists table (top 8 to 10):**
   `Rank | Name | CLI | Meaning / Vibe | Verified Free Domains | crates.io | GitHub | Notes / Risks`
2. **Top 3 recommendations:** One concrete sentence per pick explaining why it wins.
3. **Rejected list:** One line per checked candidate that failed, with the exact collision reason.

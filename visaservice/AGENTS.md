# AGENTS.md

## Coding Style
- Never patch a failing test you didn't write unless explicitly told to do so.
- For refactors/renames, search usages across every crate of the repository's
  Cargo workspace (`Cargo.toml` at the root), not only the visa service's.

## Project Note
- This is early release code, so we do not care about migrating existing
  database state.

## Proven code
- `libeval`, and in `vs` everything in a `verus!` block (visa requests, revocation,
  freshness, joining, renewals and login nonces), are formally proven. The rules,
  assumptions, examples and habits in `libeval/AGENTS.md` hold for both
  crates: a contract or an assumption changes only with the operator's approval.
- Each crate has its own `src/verus_specs.rs`, `trusted.txt` and `verify.sh`.
  Specs of types both crates use are in `libeval`'s.

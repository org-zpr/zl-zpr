# AGENTS.md

## Coding Style
- Never patch a failing test you didn't write unless explicitly told to do so.
- For refactors/renames, search usages across every crate of the repository's
  Cargo workspace (`Cargo.toml` at the root), not only the visa service's.

## Project Note
- This is early release code, so we do not care about migrating existing
  database state.

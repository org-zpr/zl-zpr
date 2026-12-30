# AGENTS.md

`libeval` decides who may connect and which packets get a visa. Those decisions
are formally proven with [Verus](https://github.com/verus-lang/verus): the
verifier checks the functions that ship against the contracts written on them.
What is proven, and what isn't: "What is proven" in `docs/VISA_SERVICE.md`.

## Rules

- **A contract is the specification. Changing one needs the operator's
  approval, before the change** (operator decision, 2026-12-24). A contract is
  the `requires` and `ensures` of a function and every `spec fn` they use. If
  the behavior has to change, propose the new contract first.
- **So does adding or strengthening an assumption** (same decision): anything
  that `trusted.txt` lists, and the contract of anything on that list.
- If a proof fails, either the change breaks the contract or the proof needs a
  hint. Never weaken a contract, add a `requires`, or mark a function
  `external_body` to make it pass. Loop invariants, `assert`s, `proof` blocks
  and lemmas are hints: change them freely.
- Keep proven functions inside `verus! { ... }`. Code outside it is not checked.
- Run `./verify.sh` after every change here (Linux x86-64 only), beside
  the usual tests. CI's `proof` job runs the same script.

## Where things are

| What | Where |
|---|---|
| Contracts and proof hints | on the functions, inside `verus!` blocks |
| What the contracts mean, assumptions about outside code, shared lemmas | `src/verus_specs.rs`, compiled only by the verifier |
| The list of assumptions, which `verify.sh` compares with the sources | `trusted.txt` |
| Log messages of proven code (the verifier can't read `tracing` macros) | `src/eval_log.rs`; `src/vreq_log.rs` and `src/conn_log.rs` in `vs` |
| Examples | the `spots` and `join_spots` modules in `src/eval.rs`; the modules named `spots` or `*_spots` in `vs` |

`cargo build` erases contracts and proofs, so they cost nothing at run time.

## Assumptions

Each one has a `// TRUSTED: <why it is safe>` comment directly above it, and a
unit test if its code does more than return a field. After the operator has
approved a change, write the list again and commit it with the change:

```bash
./verify.sh --list-trusted >trusted.txt
```

The list holds only the first line of each item. A change to the contract of an
item already on it goes unnoticed by the script, so look for it in review.

## Examples

- `/// pdd_spot:` marks an example that must hold. The verifier proves it from
  the contracts alone, and `cargo test` runs it on the real code.
- `/// pdd_refute:` marks a wrong example. It shows that the contracts rule out
  a wrong answer. Give the test `#[cfg(pdd_refute = "<name>")]`, and end the
  line of the one `runtime_assert` that must fail with `// must fail: <name>`.
  `verify.sh` fails if the verifier rejects anything else, or accepts it.
  The assertion must be false for the real code too: a true one that the
  contracts don't promise shows nothing. No script checks that.

A new or changed contract needs both kinds.

## Verus habits

- Declare no new types in `verus_specs.rs`, only specs of existing ones.
- Constants of another crate can't be read: use a local copy and a compile-time
  equality assertion, as for the protocol numbers in `eval.rs`.
- Compare strings with `.as_str() == k`, and an `Option` of an enum with
  `matches!`.
- State contracts over texts (`text@`), not `String`s: a `HashSet<String>` keeps
  its old `String` when an equal one is inserted.
- A loop forgets facts from outside it, bounds included: repeat them in its
  invariant.
- Clippy flags the index loops. Leave them; the invariants need the index.
- An example of an `async fn` is an `async fn` itself, inside `verus!`; a
  `#[tokio::test]` outside runs it, since the verifier can't read that attribute.

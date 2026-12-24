# Domain docs

This repository is single-context. It uses its own files in place of the
`GLOSSARY.md` and `docs/adr/` that the skills expect. Do not create those.

| A skill says | Use |
|---|---|
| `GLOSSARY.md` | `docs/TERMINOLOGY.md` |
| ADRs, `docs/adr/` | `docs/DECISIONS.md` and the `## Design decisions` section of each spec it indexes |

## Before exploring

Read `docs/TERMINOLOGY.md`, the entries in `docs/DECISIONS.md` for the area,
and the specs that "Required reading by task" in `AGENTS.md` names.

## Using and changing them

- Use the glossary's terms in issue titles, proposals and test names.
- The glossary mirrors the ZPR RFCs, and the RFC wins. Do not redefine an RFC
  term here; a term that exists only in the code goes under "Implementation
  terms".
- Record a decision where "Where a decision goes" in `docs/DECISIONS.md` says.
- If your output contradicts a recorded decision, say so and name the decision.
  Do not override it silently.

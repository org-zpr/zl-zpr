# vsapi

This directory contains the IDL description of the ZPR Visa Service API.

`common/build.rs` compiles it from here into the `zpr` crate.

Nodes and the visa service are built from one commit and upgrade together:
the schema keeps no compatibility with older nodes. Since
org-zpr/zl-zipline#359 the messages that can cross carry what makes a stale
or repeated one harmless (`vs.capnp` documents each field):

- `setTopology` carries a `version`, echoed by its reply; a node applies a
  version only once;
- `reportLinkStates` carries a `seq` per VS-API session, and each entry the
  `attempt` it reports on and the loss epoch of the link's last loss
  (`lost`); a node resends a report until it is answered;
- `registerVss` and `reauthorize` carry an `opId`, which a node reuses only
  to retry a try that got no answer, and which gets it the first try's answer.

The rules are in `docs/ZODE_LINKS.md` (rules 13 and 13a, "Reporting
contract") and `docs/VS_CONTROL_JOURNAL.md` (Design decisions).

> **Pre-Release / Beta Notice**
>
> This component is in active, early-stage development. The Cap'n Proto schemas contained here are **not stable** and should be treated as beta-quality work.
>
> - **Breaking changes may occur at any time** without prior notice or deprecation periods.
> - Schema definitions, field names, types, and overall structure are subject to significant revision.
> - Do **not** rely on these definitions for production systems until a stable release is announced.
>
> Feedback and contributions are welcome, but please be aware that any work built on top of these schemas may need to be updated as the definitions evolve.

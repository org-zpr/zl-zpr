# Master plans

A master plan sequences a multi-issue feature: ordering, cross-repository
interface contracts, per-issue scope and acceptance criteria. It is named
`YYYY-MM-DD-<topic>.md`, opens with `**Status:** IN FLIGHT`, and gets a row in
the `AGENTS.md` required-reading table while it is in flight.

**A master plan is optional.** A simple feature is planned only in `pd`: the
pd plan body holds the ordering and the interface contracts (see "Work source:
pd first" in `skills/zpr/SKILL.md`). A complicated, multi-issue feature may
also have a master plan here, usually committed on the feature's integration branch for
sharing; each issue's pd plan is written from it.

**Only in-flight plans live here.** When the umbrella closes, its final
documentation-closure child retires the plan: the lasting decisions, findings and
still-open deferred items move into the spec's `## Design decisions` section, the
plan file is deleted, and every reference to it (including its `AGENTS.md` row)
is repointed at the spec. Git history keeps the full text. The procedure is
"Plan retirement" in `skills/zpr/SKILL.md`.

Retired plans, and where their rationale now lives:

| Plan (`git show a35b224:docs/plans/<file>`) | Umbrella | Rationale now in |
|---|---|---|
| `2026-09-02-oidc-implementation-plan.md` | [zipline#1](https://github.com/org-zpr/zl-zipline/issues/1) | `docs/OIDC.md` |
| `2026-09-14-trusted-service-interplay.md` | [zipline#22](https://github.com/org-zpr/zl-zipline/issues/22) | `docs/VISA_SERVICE.md` |
| `2026-09-15-dns-integration.md` | [zipline#34](https://github.com/org-zpr/zl-zipline/issues/34) | `docs/DNS.md` |
| `2026-09-16-silent-oidc-reauth.md` | [zipline#40](https://github.com/org-zpr/zl-zipline/issues/40) | `docs/OIDC.md` |
| `2026-09-17-build-sets.md` | [zipline#57](https://github.com/org-zpr/zl-zipline/issues/57) | `zpr-dev/docs/specs/spec-003-build.md` §9 |
| `2026-09-17-machine-hostname-dns.md` | [zipline#49](https://github.com/org-zpr/zl-zipline/issues/49) | `docs/DNS.md` |
| `2026-09-22-attr-query.md` | [zipline#72](https://github.com/org-zpr/zl-zipline/issues/72) | `docs/ATTRIBUTE_SERVICE.md` |
| `2026-09-23-netns-docker-fallback.md` | [zipline#90](https://github.com/org-zpr/zl-zipline/issues/90) | `zpr-dev/docs/specs/spec-003-build.md` §9 |
| `2026-09-24-static-address-grants.md` | [zipline#95](https://github.com/org-zpr/zl-zipline/issues/95) | `docs/VISA_SERVICE.md` |
| `2026-09-25-retire-authored-address-pins.md` (`git show b817c70:docs/plans/<file>`) | [zipline#106](https://github.com/org-zpr/zl-zipline/issues/106) | `docs/VISA_SERVICE.md` |
| `2026-09-28-reauth-on-policy-install-plan.md` (`git show 43d56bd:docs/plans/<file>`) | [zipline#118](https://github.com/org-zpr/zl-zipline/issues/118) | `docs/VISA_SERVICE.md` |
| `2026-09-28-windows.md` (`git show 44e37d0:docs/plans/<file>`) | [zipline#126](https://github.com/org-zpr/zl-zipline/issues/126) | `docs/SYSTEM_OVERVIEW.md`, `docs/BUILD.md` |
| `2026-09-29-capnp-fd-passing-unix.md` (`git show c7f15ed:docs/plans/<file>`) | [zipline#140](https://github.com/org-zpr/zl-zipline/issues/140) | `docs/BUILD.md` |
| `2026-10-01-win-node.md` (`git show cc02abd:docs/plans/<file>`) | [zipline#149](https://github.com/org-zpr/zl-zipline/issues/149) | `zl-zpr-core/docs/SETUP.md` "Windows", `docs/SYSTEM_OVERVIEW.md` "Design decisions" |
| `2026-10-01-mac-node.md` (`git show 7323267:docs/plans/<file>`) | [zipline#158](https://github.com/org-zpr/zl-zipline/issues/158) | `zl-zpr-core/docs/SETUP.md` "macOS", `docs/SYSTEM_OVERVIEW.md` "Design decisions" |
| `2026-11-11-zodes.md` (org-zpr/zipline: `git show 0686fd8:docs/plans/2026-11-11-zodes.md`) | [zl-zipline#216](https://github.com/org-zpr/zl-zipline/issues/216) | `docs/ZODE_LINKS.md`, `docs/SYSTEM_OVERVIEW.md`, `docs/SECURITY_MODEL.md`, `docs/ROUTING.md`, `docs/VISA_SERVICE.md` ("Design decisions"); the core upstream rule in `docs/REPOSITORIES.md` |
| `2026-12-01-monorepo.md`, `2026-12-01-monorepo-design.md` (`git show b24000f:docs/plans/<file>`) | [zl-zipline#298](https://github.com/org-zpr/zl-zipline/issues/298) | `docs/BUILD.md` "Design decisions", "Monorepo (2026-12)" |
| `2026-12-07-zbolt.md` (`git show 0672e02b:docs/plans/<file>`) | [zl-zipline#329](https://github.com/org-zpr/zl-zipline/issues/329) | `docs/ZBOLT.md` "Design decisions" |
| `2026-12-08-zbolt-v1.1.md` (`git show 1774d1d7:docs/plans/<file>`) | [zl-zipline#338](https://github.com/org-zpr/zl-zipline/issues/338) | `docs/ZBOLT.md` "Design decisions" |
| `2026-12-11-vs-control-journal.md` (`git show 24958236:docs/plans/<file>`) | [zl-zipline#354](https://github.com/org-zpr/zl-zipline/issues/354) | `docs/VS_CONTROL_JOURNAL.md` "Design decisions", "Decision tests" |

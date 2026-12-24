# Issue tracker: GitHub, `org-zpr/zl-zipline`

Issues and specs live as GitHub issues in the private, tracker-only repository
`org-zpr/zl-zipline`. Branches and PRs live in the public `org-zpr/zl-zpr`,
where issues are disabled.

**`skills/zpr/SKILL.md` wins** wherever a skill's workflow disagrees with it.
Work comes from `pd` first; GitHub issues are the fallback.

## Rules

- Pass `--repo org-zpr/zl-zipline` to every `gh issue` and `gh label` command.
  Inside this clone `gh` infers `org-zpr/zl-zpr`, which is wrong for issues.
- Do not file or triage issues in `org-zpr/zipline` or any `org-zpr/zpr-*`
  repository.
- Never set the board Status to `Ready`: that is the operator's approval to
  start. New issues land in `Backlog`.
- Never close an issue unless the operator says so for that issue.
- Never copy private issue content into this repository. Refer to an issue as
  `org-zpr/zl-zipline#N`.
- Never file a security vulnerability as an ordinary issue. Stop and ask the
  operator (see "Public code, private discussion" in `AGENTS.md`).
- Do not write `.out-of-scope/` files: this repository is public. Record why a
  request was rejected in a comment on its issue.

## Commands

`R=org-zpr/zl-zipline` in the examples below.

- **Create**: `gh issue create --repo $R --title "..." --body-file <file>`
- **Read**: `gh issue view <n> --repo $R --json number,title,body,labels,comments`
- **List**: `gh issue list --repo $R --state open --json number,title,labels`
- **Comment**: `gh issue comment <n> --repo $R --body-file <file>`
- **Label**: `gh issue edit <n> --repo $R --add-label "..."` / `--remove-label "..."`
- **Close** (on the operator's word): `gh issue close <n> --repo $R`
- **Database id**, needed by the next two: `gh api repos/$R/issues/<n> --jq .id`
- **Add a sub-issue**: `gh api --method POST repos/$R/issues/<parent>/sub_issues -F sub_issue_id=<child-db-id>`
- **Add a blocker**: `gh api --method POST repos/$R/issues/<child>/dependencies/blocked_by -F issue_id=<blocker-db-id>`

Native dependencies and the umbrella's sub-issue order define the work order.
A `Blocked by` line in a body is only documentation of them.

## Pull requests as a triage surface

**PRs as a request surface: no.** _(`/triage` reads this flag.)_

## When a skill says

- "publish to the issue tracker": create an issue in `org-zpr/zl-zipline`.
- "fetch the relevant ticket": use **Read** above.

## Wayfinding operations

Used by `/wayfinder`.

- **Map**: one issue labelled `wayfinder:map`, holding the Notes /
  Decisions-so-far / Fog body.
- **Child ticket**: a sub-issue of the map, labelled `wayfinder:<type>`
  (`research`, `prototype`, `grilling` or `task`).
- **Labels**: the `wayfinder:*` labels do not exist until first use. Ask the
  operator before creating them.
- **Frontier**: the map's open, unassigned children with no open blocker and
  board Status `Ready`; first in map order wins. A child that is not on the
  board, or has no Status, is not eligible. Read the Status with
  `gh issue view <n> --repo $R --json projectItems`.
- **Claim**: `gh issue edit <n> --repo $R --add-assignee @me`, the session's
  first write.
- **Resolve**: comment the answer, ask the operator to close the ticket, then
  add a one-line pointer to the map's Decisions-so-far.

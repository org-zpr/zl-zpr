# Triage labels

The skills use five triage roles. Each label in `org-zpr/zl-zipline` has the
same name as its role.

| Role | Label | Meaning |
|---|---|---|
| `needs-triage` | `needs-triage` | Maintainer needs to evaluate this issue |
| `needs-info` | `needs-info` | Waiting on reporter for more information |
| `ready-for-agent` | `ready-for-agent` | Fully specified for an agent; not approval to start |
| `ready-for-human` | `ready-for-human` | Requires human implementation |
| `wontfix` | `wontfix` | Will not be worked on |

Approval to start is separate: the operator sets the board Status to `Ready`.

`NeedsHumanReview` is not a triage role. It marks an LLM-generated issue whose
relevance a human must confirm. Leave it in place when triaging.

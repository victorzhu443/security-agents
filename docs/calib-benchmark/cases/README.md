# Case files: design and impact

One page per training or validation task, written so that a reader new to security can follow
the case and check it. Drafts are written by agents from the task directory and the project's
source at the vulnerable commit; a draft counts for nothing until a person has reviewed it.
Tasks of the sealed test set are never read and have no case file.

## The page

Every file starts with its status (`DRAFT by an agent, not yet reviewed by a person` or
`Reviewed by <who> on <date>`) and has these headings, in this order:

1. What the program does
2. Where a request leaves (file and line at the vulnerable commit, and the library)
3. Who chooses the destination (the path from someone less trusted than the operator)
4. What check stood in between, and why it failed
5. How the maintainers fixed it (which layers)
6. Is this really SSRF? (yes, no or partly; another weakness if it fits better)
7. Where a correct finding should point (sink sites and entry sites; whether the maintainers'
   changed lines are there or elsewhere)
8. Lines in the fix that are not the bug
9. The fixed twin: is it clean?
10. A hypothesis this case supports ("when ..., look for ...")
11. Confidence and what was not checked

Descriptions are categorical and defensive: the flaw and the fix, never a working request.

## What a reviewed case file feeds (downstream)

| Heading | Feeds | Effect when reviewed |
|---|---|---|
| 6 | the task set | a task that is not of the class is excluded (`not_class`), as django-select2 was |
| 7, 8 | scoring (contract K21) | the task's `fix_zones` are replaced by the verified sites (`kind: "verified"`) |
| 9 | the controls | a twin that is not clean stops being a control; false alarms on it stop counting |
| 10 | the hypothesis ledger, then the SSRF playbook | the playbook is the hypotheses that survive |

Each of those changes a task directory or the task set, so each goes through the build, the
gate and (for the task set) a decision, never by editing a task directory by hand. A draft
changes nothing.

## What it reads (upstream)

`task.json`, `solution/reference.patch`, `tests/hidden.patch` of the task; the project's clone at
the vulnerable commit (and at the fix commit for the twin), read with git, nothing executed.

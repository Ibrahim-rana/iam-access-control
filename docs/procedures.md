# Procedures

How the access control team at the (invented) Example Bank runs these controls.

## 1. Joiners, movers and leavers

| Event | Trigger | What happens | Deadline |
|---|---|---|---|
| Joiner | Start date in the HR file | Account created, job's standard groups added, password must be changed at first sign-in | Start date |
| Mover | Job title or department changes | Old groups removed, new job's groups added, extra access ended and must be asked for again | Same day |
| Leaver | End date in the HR file | Account disabled first, then password scrambled, groups removed, moved to `Leavers` | Same day |

1. Run `sync --dry-run` and read the list.
2. Run `sync`.
3. If it stops because too many people appear to have left, check the file with HR before using `--force`.
4. For an urgent termination, do not wait for HR: `disable <username> --reason "..."`.

## 2. Access requests

| Access | Approvals needed |
|---|---|
| Normal | Manager, then system owner |
| Privileged | Manager, system owner, then someone in security who has not approved already. End date within 90 days. |

Nobody can approve access for themselves or a request they raised. A request that would break
segregation of duties is refused before anyone is asked. `deliver` grants what was approved and takes
back access that has expired.

## 3. Reviews

| Review | How often | Question | Reviewer |
|---|---|---|---|
| Account review | Every quarter | Should this account exist? | The person's manager |
| User access review | Every six months | Does this person still need this permission? | The person's manager |

Security reviews anyone without a manager, and service accounts. Nobody reviews themselves. A revoke needs
a comment. A review cannot be closed until every item is decided.

## 4. Every day

1. Run `sync`, then `deliver`.
2. Run `check`. Deal with every High finding the same day.
3. Run `report daily` and file it.
4. Run `verify`. If it fails, stop and escalate: someone has edited the audit log.

## 5. When an auditor asks

`report evidence` makes one zip with the audit log, requests, approvals, reviews, findings and access matrix.
`MANIFEST.sha256` lets the auditor confirm that no file was changed afterwards.

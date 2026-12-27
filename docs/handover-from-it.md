# Moving access control from IT to information security

IT builds and runs systems. If the same team also decides who gets access, nobody independent is checking.
This is the plan for moving the work without anyone losing access by accident.

| Phase | What moves | Done when |
|---|---|---|
| 1. Find out | Export all accounts and groups. List every service account and its owner. Write the access matrix with system owners. | Every group in Active Directory has an owner |
| 2. Clean up | Run `check`. Fix orphaned, duplicate, dormant and undocumented accounts. | No High findings are open |
| 3. Run together | Security approves and runs `sync`; IT watches. Compare results daily for two weeks. | Ten working days with no difference |
| 4. Hand over | IT's rights to change access groups are removed. IT keeps an emergency account, sealed and monitored. | IT can no longer change access groups |
| 5. Prove it | First quarterly account review and first evidence pack. | Internal audit accepts the pack |

## Who does what afterwards

| Task | Security | IT | Manager | System owner | HR |
|---|---|---|---|---|---|
| Joiner, mover, leaver | Does it | Told | Told | | Sends the file |
| Approve normal access | | | Approves | Approves | |
| Approve privileged access | Approves | | Approves | Approves | |
| Reviews | Runs them | | Decides | Consulted | |
| Keep servers running | | Does it | | | |

## If it goes wrong

Each change is in the audit log with the groups that were removed, so access can be put back by hand from that entry.

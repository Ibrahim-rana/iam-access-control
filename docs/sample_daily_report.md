# Access control daily report, 27 December 2026

**Open findings:** 6 high, 4 medium, 1 low  
**Audit log:** OK. Audit log is intact: 20 entries, last hash 26ef872f6f6bb64b

## Activity today

- access.granted: 1
- account.created: 13
- directory.setup: 1
- request.approved: 2
- request.created: 2
- review.started: 1

## Requests waiting for approval

- #2 E1008 wants PRIV-Server-Admin: Patch weekend

## Reviews in progress

- #1 (access): 0 of 34 decided, due 2027-01-10

## Findings

| Risk | Finding | Account | Detail | Action |
|---|---|---|---|---|
| High | Conflicting access | ravi.menon | APP-Payments-Create with APP-Payments-Release | Remove one of them |
| High | Orphaned account | temp.contractor | No matching person in the HR file | Find the owner or disable it |
| High | Service account differs from the register | svc-accounts | Has ['API-Accounts-Read', 'API-Payments-Submit'], documented as ['API-Accounts-Read'] | Correct the access or the register |
| High | Unapproved domain privilege | bilal.aziz | Member of Domain Admins, directly or through another group | Remove it |
| High | Unapproved domain privilege | bilal.aziz | Member of Administrators, directly or through another group | Remove it |
| High | Undocumented service account | svc-legacy | Not in the API register | Find the owner, document or disable it |
| Medium | Access without approval | bilal.aziz | Helpdesk Tier 2 is not part of IT Support Analyst and has no approved request | Remove it or raise a request |
| Medium | Access without approval | ravi.menon | APP-Payments-Release is not part of Payments Officer and has no approved request | Remove it or raise a request |
| Medium | Dormant account | yusuf.demir | Last sign-in 09 Aug 2026 | Confirm it is needed or disable it |
| Medium | Duplicate accounts | pete.costa, peter.costa | Employee E1006 has 2 enabled accounts | Keep one |
| Low | API review overdue | svc-accounts | Accounts API, last reviewed 2026-02-10 | Review its permissions |

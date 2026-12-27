# IAM Access Control

Identity and access management controls for a bank's Active Directory: who gets access, who approved it, who
still needs it, and the evidence to prove it.

It runs against a **real Active Directory domain** (Samba AD DC, built by a script in this repository) over
LDAPS with certificate checking. Example Bank and everyone in it are invented.

## What it does

| Control | Command |
|---|---|
| **Joiners, movers, leavers.** Creates accounts, changes access when the job changes, and disables leavers on their last day. | `sync` |
| **Access requests.** Manager and system owner approve. Privileged access also needs security and an end date. Nobody approves their own. | `request` `approve` `deliver` |
| **Role-based access control.** One matrix of jobs, permissions and owners, with segregation of duties. | `config/access_matrix.yaml` |
| **Reviews.** Quarterly account review and semi-annual user access review, with revokes applied to Active Directory. | `review` |
| **Checks.** Dormant, duplicate and orphaned accounts, unapproved or conflicting access, and hidden domain admins. | `check` |
| **Service accounts and APIs.** Compares each service account with what the API register says it may do. | `config/api_inventory.yaml` |
| **Audit evidence.** Daily report, an audit log that shows if it was edited, and one zip for the auditor. | `report` `verify` |

## Example

`check`, after the lab script plants some typical problems:

```
RISK    FINDING                                    ACCOUNT                  DETAIL
High    Conflicting access                         ravi.menon               APP-Payments-Create with APP-Payments-Release
High    Orphaned account                           temp.contractor          No matching person in the HR file
High    Service account differs from the register  svc-accounts             Has ['API-Accounts-Read', 'API-Payments-Submit'], ...
High    Unapproved domain privilege                bilal.aziz               Member of Domain Admins, directly or through another group
High    Undocumented service account               svc-legacy               Not in the API register
Medium  Dormant account                            yusuf.demir              Last sign-in 09 Aug 2026
Medium  Duplicate accounts                         pete.costa, peter.costa  Employee E1006 has 2 enabled accounts
```

Bilal is not in Domain Admins. He is in "Helpdesk Tier 2", which someone put inside Domain Admins. Looking at the
group's direct members would miss him, so the check asks Active Directory to follow nested groups.

A full [daily report](docs/sample_daily_report.md) is in `docs`.

## Run it

You need Ubuntu 24.04 (or WSL) and Python 3.11 or newer.

```bash
sudo apt-get install -y samba samba-ad-dc samba-ad-provision winbind ldb-tools
sudo bash lab/setup_ad.sh                        # a throwaway domain on this machine
pip install -r requirements.txt
export AD_PASSWORD='Lab-Only-Passw0rd!'     # lab only

python -m iam.cli setup
python -m iam.cli sync --dry-run
python -m iam.cli sync
PYTHONPATH=. python lab/break_things.py     # plant problems
python -m iam.cli check

python -m iam.cli request E1003 APP-CoreBank-ReadOnly --reason "Month end cover" --by E1003 --until 2027-06-30
python -m iam.cli approve 1 --as E1002      # manager
python -m iam.cli approve 1 --as E1002      # system owner (the same person here)
python -m iam.cli deliver

python -m iam.cli review start --kind access
python -m iam.cli report daily --out daily.md
python -m iam.cli report evidence --out evidence.zip
python -m iam.cli verify
```

## Decisions worth explaining

- **Disable first, tidy up second.** A leaver's account is turned off before groups are removed, so access stops even
  if a later step fails.
- **A broken HR file must not lock out the bank.** If more than 20% of accounts look like leavers, it stops and
  asks a person.
- **Movers do not collect access.** They keep only what the new job includes. Anything extra must be requested again.
- **Privileged access is never automatic.** The matrix refuses to load if a job includes it.
- **The audit log is a hash chain.** Each entry includes the hash of the one before, so an edit or a deletion in the
  middle breaks it. Deleting the newest entries would not show, so the last hash is printed in each daily report.

## Tests

```bash
pytest                                       # the rules, no server needed
AD_PASSWORD='Lab-Only-Passw0rd!' pytest      # also the full story against the lab domain
```

The live test covers a joiner, a mover, a same-day leaver, a request that expires, and that a disabled account can no
longer sign in. GitHub Actions runs both.

## Limits

- It is a learning project, tested on Samba's Active Directory, not on Windows Server or in a real bank.
- `--by` and `--as` trust the person typing. A real system would tie approvals to a signed-in user.
- The lab signs in as the domain administrator. A real one would use an account that can only change these OUs.
- One-time passwords are not delivered to anyone, and someone who comes back is not re-enabled automatically.

## More

- [Procedures](docs/procedures.md)
- [Moving access control from IT to information security](docs/handover-from-it.md)
- [How this maps to SailPoint](docs/sailpoint-mapping.md)

Built with AI assistance (Claude).

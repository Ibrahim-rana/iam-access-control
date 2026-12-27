# How this maps to SailPoint

Large banks do this work in an identity governance product such as SailPoint Identity Security Cloud. This
project does **not** connect to SailPoint and is not a replacement for it. It implements the same ideas in small
code, which is a good way to understand what the product is doing.

| Idea | In this project | SailPoint term |
|---|---|---|
| The trusted list of people | `data/hr_staff.csv` | Authoritative source |
| Reading accounts from Active Directory | `ActiveDirectory.accounts()` | Account aggregation |
| Linking an account to a person | `employeeID` | Correlation |
| An account with no person | "Orphaned account" finding | Uncorrelated account |
| A permission | Active Directory group | Entitlement |
| Access that comes with a job | `roles` in the access matrix | Role and access profile |
| Joiner, mover, leaver | `sync` | Lifecycle states and provisioning |
| Asking for more access | `request`, `approve`, `deliver` | Access request |
| Quarterly and semi-annual reviews | `review` | Certification campaign |
| Access that must not be combined | `conflicts` in the matrix | Separation of duties policy |

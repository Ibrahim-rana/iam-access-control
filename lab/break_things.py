"""LAB ONLY: plants the kinds of problems a real domain collects, so the checks have something to find."""
from datetime import datetime, timedelta, timezone

import ldap3

from iam.config import Employee, Settings, load_staff
from iam.directory import ActiveDirectory

cfg = Settings()
ad, staff = ActiveDirectory(cfg), load_staff(cfg.hr)


def filetime(days_ago: int) -> int:
    when = datetime.now(timezone.utc) - timedelta(days=days_ago)
    return int((when - datetime(1601, 1, 1, tzinfo=timezone.utc)).total_seconds()) * 10_000_000


def last_seen(username: str, days_ago: int) -> None:
    ad._do(ad.c.modify(ad.accounts()[username].dn, {"lastLogonTimestamp": [(ldap3.MODIFY_REPLACE, [filetime(days_ago)])]}),
           "Set last sign-in")


for name in ad.accounts():
    if "." in name:
        last_seen(name, 2)
last_seen("yusuf.demir", 140)                                                       # dormant
ghost = Employee("", "Temp", "Contractor", "", "", "", staff["E1001"].start, None)
ad.create_user(ghost, "temp.contractor")                                            # orphaned
twin = Employee("E1006", "Pete", "Costa", "Payments", "Payments Officer", "E1005", staff["E1006"].start, None)
ad.create_user(twin, "pete.costa")                                                  # duplicate
ad.add_to_group(ad.accounts()["ravi.menon"], "APP-Payments-Release")                # can create AND release payments
ad.create_group("Helpdesk Tier 2", "Looks harmless")
ad.add_to_group(ad.accounts()["bilal.aziz"], "Helpdesk Tier 2")
domain_admins = ad._group_dn("Domain Admins")
ad._do(ad.c.modify(domain_admins, {"member": [(ldap3.MODIFY_ADD, [ad._group_dn("Helpdesk Tier 2")])]}), "Nest group")
for svc, group in (("svc-payments", "API-Payments-Submit"), ("svc-accounts", "API-Accounts-Read"), ("svc-legacy", None)):
    ad.create_service_account(svc, "Lab service account")
    if group:
        ad.add_to_group(ad.accounts()[svc], group)
ad.add_to_group(ad.accounts()["svc-accounts"], "API-Payments-Submit")               # more access than documented
print("Planted: dormant, orphaned, duplicate, conflicting, hidden admin, and service account problems")

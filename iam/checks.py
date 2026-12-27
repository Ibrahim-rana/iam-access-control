"""Finds accounts and access that should not be there."""
from __future__ import annotations

from datetime import date, datetime, time, timezone

from . import requests
from .config import Employee, Matrix
from .directory import Account, ActiveDirectory, older_than
from .lifecycle import by_employee
from .store import Store

DORMANT_DAYS, SERVICE_PASSWORD_DAYS, API_REVIEW_DAYS = 90, 365, 180
BUILT_IN = {"Administrator", "Guest", "krbtgt"}
ORDER = {"High": 0, "Medium": 1, "Low": 2}


def run(ad: ActiveDirectory, store: Store, matrix: Matrix, staff: dict[str, Employee], apis: list[dict],
        today: date) -> list[dict]:
    accounts = ad.accounts()
    privileged = {g: ad.nested_members(g) for g in matrix.builtin_privileged}
    return evaluate(accounts, privileged, store, matrix, staff, apis, today)


def evaluate(accounts: dict[str, Account], privileged: dict[str, set[str]], store: Store, matrix: Matrix,
             staff: dict[str, Employee], apis: list[dict], today: date) -> list[dict]:
    now = datetime.combine(today, time(23, 59), timezone.utc)
    found: list[dict] = []

    def add(risk: str, kind: str, who: str, detail: str, action: str) -> None:
        found.append({"risk": risk, "finding": kind, "account": who, "detail": detail, "action": action})

    people = {u: a for u, a in accounts.items() if u not in BUILT_IN and not a.is_service}
    services = {u: a for u, a in accounts.items() if a.is_service}

    for u, a in people.items():
        if not a.enabled:
            if a.groups:
                add("Medium", "Disabled account keeps access", u, ", ".join(sorted(a.groups)), "Remove the groups")
            continue
        e = staff.get(a.employee_id)
        if e is None:
            add("High", "Orphaned account", u, "No matching person in the HR file", "Find the owner or disable it")
        elif e.has_left(today):
            add("High", "Leaver still has access", u, f"Left on {e.end}", "Disable it now")
        else:
            extra = a.groups - matrix.for_role(e.job_title) - requests.active_groups(store, e.id, today)
            for g in sorted(extra):
                add("High" if matrix.is_privileged(g) else "Medium", "Access without approval", u,
                    f"{g} is not part of {e.job_title} and has no approved request", "Remove it or raise a request")
        if older_than(a.last_logon or a.created, DORMANT_DAYS, now):
            last = f"Last sign-in {a.last_logon:%d %b %Y}" if a.last_logon else f"Never used, created {a.created:%d %b %Y}"
            add("Medium", "Dormant account", u, last, "Confirm it is needed or disable it")
        for x, y in matrix.conflicts_in(a.groups):
            add("High", "Conflicting access", u, f"{x} with {y}", "Remove one of them")

    for emp, accs in by_employee({u: a for u, a in people.items() if a.enabled}).items():
        if len(accs) > 1:
            add("Medium", "Duplicate accounts", ", ".join(sorted(a.username for a in accs)),
                f"Employee {emp} has {len(accs)} enabled accounts", "Keep one")

    for group, members in privileged.items():
        for u in sorted(members - matrix.builtin_allowed):
            if u in accounts and accounts[u].enabled:
                add("High", "Unapproved domain privilege", u, f"Member of {group}, directly or through another group",
                    "Remove it")

    registered = {i["service_account"]: i for i in apis}
    for u, a in services.items():
        if not a.enabled:
            continue
        if u not in registered:
            add("High", "Undocumented service account", u, "Not in the API register", "Find the owner, document or disable it")
            continue
        documented = set(registered[u]["groups"])
        if a.groups != documented:
            add("High", "Service account differs from the register", u,
                f"Has {sorted(a.groups) or 'nothing'}, documented as {sorted(documented)}", "Correct the access or the register")
        if older_than(a.password_set, SERVICE_PASSWORD_DAYS, now) or a.never_expires:
            add("Medium", "Old service password", u, "Older than a year or set to never expire", "Change the password")
    for i in apis:
        owner = staff.get(i["owner"])
        if owner is None or not owner.works_here(today):
            add("Medium", "API has no active owner", i["service_account"], i["api"], "Name a new owner")
        if i["service_account"] not in services:
            add("Low", "API register out of date", i["service_account"], "The account does not exist", "Update the register")
        if (today - i["last_reviewed"]).days > API_REVIEW_DAYS:
            add("Low", "API review overdue", i["service_account"], f"{i['api']}, last reviewed {i['last_reviewed']}",
                "Review its permissions")
    return sorted(found, key=lambda f: (ORDER[f["risk"]], f["finding"], f["account"]))

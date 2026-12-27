"""Joiners, movers and leavers: keeps Active Directory in step with HR."""
from __future__ import annotations

import re
import unicodedata
from datetime import date

from .config import Employee, Matrix
from .directory import LEAVERS_OU, ActiveDirectory, Account
from .store import Store


class SafetyStop(RuntimeError):
    pass


def make_username(e: Employee, taken: set[str]) -> str:
    plain = unicodedata.normalize("NFKD", f"{e.first_name}.{e.last_name}").encode("ascii", "ignore").decode().lower()
    base = re.sub(r"[^a-z0-9.]", "", plain)[:18] or e.id.lower()
    name, n = base, 2
    while name.lower() in taken:
        name, n = f"{base}{n}", n + 1
    return name


def by_employee(accounts: dict[str, Account]) -> dict[str, list[Account]]:
    out: dict[str, list[Account]] = {}
    for a in accounts.values():
        if a.employee_id:
            out.setdefault(a.employee_id, []).append(a)
    return out


def disable(ad: ActiveDirectory, store: Store, a: Account, actor: str, reason: str) -> None:
    """Turn the account off first, so access stops even if a later step fails."""
    ad.set_enabled(a, False)
    ad.scramble_password(a)
    removed = sorted(a.groups)
    for g in removed:
        ad.remove_from_group(a, g)
    if not a.is_service:
        ad.move(a, LEAVERS_OU)
    store.log(actor, "account.disabled", a.username, reason=reason, removed_groups=removed)


def sync(ad: ActiveDirectory, store: Store, matrix: Matrix, staff: dict[str, Employee], today: date, actor: str,
         dry_run: bool = False, force: bool = False) -> list[dict]:
    accounts = ad.accounts()
    owned = by_employee(accounts)
    leavers = [(staff[i], a) for i, accs in owned.items() if i in staff and staff[i].has_left(today)
               for a in accs if a.enabled]
    live = sum(a.enabled for a in accounts.values())
    # A broken HR file could look like everyone resigned. Stop and let a person decide.
    if len(leavers) > max(3, live * 0.2) and not force and not dry_run:
        raise SafetyStop(f"HR file would disable {len(leavers)} of {live} accounts. Check it, then use --force")

    done: list[dict] = []

    def note(kind: str, who: str, what: str) -> None:
        done.append({"type": kind, "account": who, "change": what})

    for e, a in leavers:
        note("leaver", a.username, f"disable, remove {len(a.groups)} groups")
        if not dry_run:
            disable(ad, store, a, actor, f"left on {e.end}")

    taken = {u.lower() for u in accounts}
    for e in staff.values():
        if not e.works_here(today):
            continue
        role = matrix.for_role(e.job_title)
        if e.id not in owned:
            username = make_username(e, taken)
            taken.add(username)
            note("joiner", username, f"create as {e.job_title}: {', '.join(sorted(role))}")
            if not dry_run:
                ad.create_user(e, username)      # the one-time password goes to the manager, never to a log
                a = ad.accounts()[username]
                for g in sorted(role):
                    ad.add_to_group(a, g)
                store.log(actor, "account.created", username, employee=e.id, job=e.job_title, groups=sorted(role))
            continue
        for a in owned[e.id]:
            if a.enabled and (a.job_title, a.department) != (e.job_title, e.department):
                # Movers lose everything their new job does not include. Extra access must be asked for again.
                remove, add = sorted(a.groups - role), sorted(role - a.groups)
                note("mover", a.username, f"{a.job_title} -> {e.job_title}: remove {remove}, add {add}")
                if not dry_run:
                    old = a.job_title
                    for g in remove:
                        ad.remove_from_group(a, g)
                    for g in add:
                        ad.add_to_group(a, g)
                    ad.update_job(a, e)
                    store.run("UPDATE requests SET status='ended' WHERE employee_id=? AND status IN "
                              "('active','approved','pending')", e.id)
                    store.log(actor, "account.moved", a.username, old=old, new=e.job_title, removed=remove, added=add)
    return done


def deliver(ad: ActiveDirectory, store: Store, matrix: Matrix, staff: dict[str, Employee], today: date,
            actor: str) -> list[dict]:
    """Grant approved requests, and take back access whose end date has passed."""
    owned, done = by_employee(ad.accounts()), []
    for r in store.rows("SELECT * FROM requests WHERE status IN ('approved','active') ORDER BY id"):
        accs = [a for a in owned.get(r["employee_id"], []) if a.enabled]
        expired = r["expires"] is not None and r["expires"] <= today.isoformat()
        employed = r["employee_id"] in staff and staff[r["employee_id"]].works_here(today)
        if expired or not employed or not accs:
            for a in accs:
                if r["group_name"] not in matrix.for_role(staff[r["employee_id"]].job_title):
                    ad.remove_from_group(a, r["group_name"])
            store.run("UPDATE requests SET status='ended' WHERE id=?", r["id"])
            store.log(actor, "access.ended", r["employee_id"], request=r["id"], group=r["group_name"])
            done.append({"type": "ended", "account": r["employee_id"], "change": r["group_name"]})
        elif r["status"] == "approved":
            held = accs[0].groups | {r["group_name"]}
            if any(r["group_name"] in c for c in matrix.conflicts_in(held)):    # access may have changed since approval
                store.run("UPDATE requests SET status='rejected' WHERE id=?", r["id"])
                store.log(actor, "access.refused", accs[0].username, request=r["id"], group=r["group_name"])
                continue
            ad.add_to_group(accs[0], r["group_name"])
            store.run("UPDATE requests SET status='active' WHERE id=?", r["id"])
            store.log(actor, "access.granted", accs[0].username, request=r["id"], group=r["group_name"])
            done.append({"type": "granted", "account": accs[0].username, "change": r["group_name"]})
    return done


__all__ = ["sync", "deliver", "disable", "make_username", "by_employee", "SafetyStop"]

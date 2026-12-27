"""Quarterly account reviews and semi-annual user access reviews."""
from __future__ import annotations

import csv
from datetime import date, timedelta

from .config import Employee, Matrix
from .directory import ActiveDirectory
from .checks import BUILT_IN
from .lifecycle import disable
from .store import Store, now

KINDS = {"account": "Quarterly account review", "access": "Semi-annual user access review"}
FIELDS = ["item", "username", "person", "job_title", "access", "reviewer", "decision", "comment"]


class ReviewError(ValueError):
    pass


def _reviewer(emp: str, staff: dict[str, Employee], matrix: Matrix, today: date) -> str:
    """The person's manager, or security if there is none. Never the person themselves."""
    e = staff.get(emp)
    manager = staff.get(e.manager_id) if e else None
    if manager and manager.id != emp and manager.works_here(today):
        return manager.id
    return next(s for s in matrix.security_team if s != emp)


def start(ad: ActiveDirectory, store: Store, matrix: Matrix, staff: dict[str, Employee], kind: str, today: date,
          actor: str, days: int = 14) -> int:
    if store.one("SELECT 1 FROM reviews WHERE kind=? AND closed IS NULL", kind):
        raise ReviewError(f"A {KINDS[kind].lower()} is already open")
    rid = store.run("INSERT INTO reviews(kind,started,due) VALUES(?,?,?)", kind, today.isoformat(),
                    (today + timedelta(days=days)).isoformat())
    count = 0
    for a in ad.accounts().values():
        if not a.enabled or a.username in BUILT_IN:
            continue
        # An account review asks "should this account exist?". An access review asks about every permission.
        for access in (["Account"] if kind == "account" else sorted(a.groups)):
            store.run("INSERT INTO review_items(review_id,username,access,reviewer) VALUES(?,?,?,?)", rid, a.username,
                      access, _reviewer(a.employee_id, staff, matrix, today))
            count += 1
    store.log(actor, "review.started", KINDS[kind], review=rid, items=count)
    return rid


def export(ad: ActiveDirectory, store: Store, rid: int, path: str) -> int:
    accounts = ad.accounts()
    rows = store.rows("SELECT * FROM review_items WHERE review_id=? ORDER BY reviewer,username,access", rid)
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, FIELDS)
        w.writeheader()
        for r in rows:
            a = accounts.get(r["username"])
            w.writerow({"item": r["id"], "username": r["username"], "person": a.name if a else "",
                        "job_title": a.job_title if a else "", "access": r["access"], "reviewer": r["reviewer"],
                        "decision": r["decision"] or "", "comment": r["comment"] or ""})
    return len(rows)


def record(store: Store, rid: int, path: str, reviewer: str) -> int:
    """Read one reviewer's decisions from the file. They can only decide their own items."""
    n = 0
    with open(path, newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            decision = row["decision"].strip().lower()
            if not decision or row["reviewer"] != reviewer:
                continue
            item = store.one("SELECT * FROM review_items WHERE id=? AND review_id=?", row["item"], rid)
            if not item or item["reviewer"] != reviewer or item["username"] != row["username"] or item["access"] != row["access"]:
                raise ReviewError(f"Item {row['item']} does not match what was sent to {reviewer}")
            if decision not in ("keep", "revoke"):
                raise ReviewError(f"Item {row['item']}: decision must be keep or revoke")
            if decision == "revoke" and not row["comment"].strip():
                raise ReviewError(f"Item {row['item']}: a revoke needs a comment")
            if item["applied"]:
                continue
            store.run("UPDATE review_items SET decision=?,comment=?,decided_by=?,decided_at=? WHERE id=?",
                      decision, row["comment"].strip(), reviewer, now(), item["id"])
            store.log(reviewer, f"review.{decision}", item["username"], review=rid, access=item["access"])
            n += 1
    return n


def close(ad: ActiveDirectory, store: Store, rid: int, actor: str) -> dict:
    """Apply the revokes. A review cannot be closed while anything is undecided."""
    if store.one("SELECT closed FROM reviews WHERE id=?", rid)["closed"]:
        raise ReviewError(f"Review {rid} is already closed")
    waiting = store.rows("SELECT reviewer,COUNT(*) n FROM review_items WHERE review_id=? AND decision IS NULL GROUP BY reviewer", rid)
    if waiting:
        raise ReviewError("Still waiting for: " + ", ".join(f"{r['reviewer']} ({r['n']} items)" for r in waiting))
    accounts, revoked = ad.accounts(), 0
    for i in store.rows("SELECT * FROM review_items WHERE review_id=? AND decision='revoke' AND applied=0", rid):
        a = accounts.get(i["username"])
        if a and i["access"] == "Account":
            disable(ad, store, a, actor, f"review {rid}: {i['comment']}")
        elif a:
            ad.remove_from_group(a, i["access"])
            store.run("UPDATE requests SET status='ended' WHERE employee_id=? AND group_name=? AND status='active'",
                      a.employee_id, i["access"])
            store.log(actor, "access.revoked", a.username, review=rid, group=i["access"], reason=i["comment"])
        store.run("UPDATE review_items SET applied=1 WHERE id=?", i["id"])
        revoked += 1
    total = store.one("SELECT COUNT(*) n FROM review_items WHERE review_id=?", rid)["n"]
    store.run("UPDATE reviews SET closed=? WHERE id=?", now(), rid)
    store.log(actor, "review.closed", str(rid), items=total, revoked=revoked)
    return {"items": total, "revoked": revoked, "kept": total - revoked}

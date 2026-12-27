"""Command line: python -m iam.cli --help"""
from __future__ import annotations

import argparse
import sys
from datetime import date
from pathlib import Path

from . import checks, lifecycle, reports, requests, reviews
from .config import Matrix, Settings, load_apis, load_staff
from .directory import GROUPS_OU, LEAVERS_OU, SERVICE_OU, STAFF_OU, ActiveDirectory, DirectoryError
from .store import Store


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="iam", description="Identity and access management controls for Active Directory")
    p.add_argument("--actor", default="iam-operator", help="who is running this (goes in the audit log)")
    p.add_argument("--today", type=date.fromisoformat, default=date.today(), help="run as if it were this date")
    s = p.add_subparsers(dest="cmd", required=True)
    s.add_parser("setup", help="create the OUs and access groups from the matrix")
    x = s.add_parser("sync", help="apply joiners, movers and leavers from the HR file")
    x.add_argument("--dry-run", action="store_true")
    x.add_argument("--force", action="store_true", help="allow an unusually large number of leavers")
    x = s.add_parser("disable", help="disable one account now")
    x.add_argument("username")
    x.add_argument("--reason", required=True)
    x = s.add_parser("request", help="ask for extra access")
    x.add_argument("employee")
    x.add_argument("group")
    x.add_argument("--reason", required=True)
    x.add_argument("--by", required=True)
    x.add_argument("--until", type=date.fromisoformat)
    for name in ("approve", "reject"):
        x = s.add_parser(name, help=f"{name} a request")
        x.add_argument("id", type=int)
        x.add_argument("--as", dest="approver", required=True)
    s.add_parser("deliver", help="grant approved requests and remove expired access")
    s.add_parser("check", help="look for accounts and access that should not be there")
    x = s.add_parser("review", help="run account and access reviews")
    x.add_argument("step", choices=["start", "export", "record", "close"])
    x.add_argument("--kind", choices=list(reviews.KINDS))
    x.add_argument("--id", type=int)
    x.add_argument("--file")
    x.add_argument("--reviewer")
    x = s.add_parser("report", help="daily report, access matrix or evidence pack")
    x.add_argument("kind", choices=["daily", "matrix", "evidence"])
    x.add_argument("--out", required=True)
    s.add_parser("verify", help="prove the audit log has not been changed")
    return p


def table(rows: list[dict]) -> None:
    if not rows:
        print("Nothing to show.")
        return
    keys = list(rows[0])
    width = {k: max(len(k), *(len(str(r[k])) for r in rows)) for k in keys}
    for r in [{k: k.upper() for k in keys}, *rows]:
        print("  ".join(str(r[k]).ljust(width[k]) for k in keys).rstrip())


def main(argv: list[str] | None = None) -> int:
    a, cfg = parser().parse_args(argv), Settings()
    store, matrix, staff = Store(cfg.db), Matrix.load(cfg.matrix), load_staff(cfg.hr)
    try:
        if a.cmd == "verify":
            ok, message = store.verify_audit()
            print(message)
            return 0 if ok else 1
        if a.cmd == "request":
            print(f"Request #{requests.create(store, matrix, staff, a.employee, a.group, a.reason, a.by, a.until, a.today)} created")
            return 0
        if a.cmd in ("approve", "reject"):
            print(f"Request #{a.id} is now {requests.decide(store, matrix, staff, a.id, a.approver, a.cmd == 'approve', a.today)}")
            return 0
        if a.cmd == "report" and a.kind == "matrix":
            Path(a.out).write_bytes(reports.matrix_workbook(matrix, staff))
            print(f"Wrote {a.out}")
            return 0

        ad = ActiveDirectory(cfg)
        if a.cmd == "setup":
            for ou in (STAFF_OU, LEAVERS_OU, SERVICE_OU, GROUPS_OU):
                ad.create_ou(ou)
            for g, info in matrix.groups.items():
                ad.create_group(g, f"{info['system']}: {info['permission']}")
            store.log(a.actor, "directory.setup", cfg.base_dn, groups=len(matrix.groups))
            print(f"Created 4 OUs and {len(matrix.groups)} groups")
        elif a.cmd == "sync":
            table(lifecycle.sync(ad, store, matrix, staff, a.today, a.actor, a.dry_run, a.force))
        elif a.cmd == "disable":
            account = ad.accounts().get(a.username)
            if not account:
                raise DirectoryError(f"No account called {a.username}")
            lifecycle.disable(ad, store, account, a.actor, a.reason)
            print(f"{a.username} is disabled")
        elif a.cmd == "deliver":
            table(lifecycle.deliver(ad, store, matrix, staff, a.today, a.actor))
        elif a.cmd == "check":
            table(checks.run(ad, store, matrix, staff, load_apis(cfg.apis), a.today))
        elif a.cmd == "review":
            if a.step == "start":
                if not a.kind:
                    raise reviews.ReviewError("Add --kind account or --kind access")
                print(f"Review #{reviews.start(ad, store, matrix, staff, a.kind, a.today, a.actor)} started")
            elif not a.id or (a.step != "close" and not a.file) or (a.step == "record" and not a.reviewer):
                raise reviews.ReviewError("export needs --id and --file; record also needs --reviewer; close needs --id")
            elif a.step == "export":
                print(f"Wrote {reviews.export(ad, store, a.id, a.file)} items to {a.file}")
            elif a.step == "record":
                print(f"Recorded {reviews.record(store, a.id, a.file, a.reviewer)} decisions from {a.reviewer}")
            else:
                print("Closed: {items} items, {revoked} revoked, {kept} kept".format(**reviews.close(ad, store, a.id, a.actor)))
        elif a.cmd == "report":
            findings = checks.run(ad, store, matrix, staff, load_apis(cfg.apis), a.today)
            if a.kind == "daily":
                Path(a.out).write_text(reports.daily(store, findings, a.today), encoding="utf-8")
            else:
                reports.evidence(store, matrix, staff, findings, a.today, a.out)
                store.log(a.actor, "evidence.exported", a.out)
            print(f"Wrote {a.out}")
        return 0
    except (ValueError, KeyError, RuntimeError) as e:
        print(f"Stopped: {e.args[0]}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())

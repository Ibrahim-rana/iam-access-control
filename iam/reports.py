"""Daily report, access matrix workbook, and an evidence pack for auditors."""
from __future__ import annotations

import csv
import hashlib
import io
import zipfile
from collections import Counter
from datetime import date

from openpyxl import Workbook
from openpyxl.styles import Alignment, Font, PatternFill

from .config import Employee, Matrix
from .store import Store


def daily(store: Store, findings: list[dict], today: date) -> str:
    day = today.isoformat()
    events = Counter(r["action"] for r in store.rows("SELECT action FROM audit WHERE substr(at,1,10)=?", day))
    waiting = store.rows("SELECT * FROM requests WHERE status='pending' ORDER BY id")
    reviews = store.rows("SELECT r.*, SUM(i.decision IS NULL) waiting, COUNT(*) total FROM reviews r "
                         "JOIN review_items i ON i.review_id=r.id WHERE r.closed IS NULL GROUP BY r.id")
    ok, message = store.verify_audit()
    risks = Counter(f["risk"] for f in findings)
    out = [f"# Access control daily report, {today:%d %B %Y}", "",
           f"**Open findings:** {risks['High']} high, {risks['Medium']} medium, {risks['Low']} low  ",
           f"**Audit log:** {'OK' if ok else 'PROBLEM'}. {message}", "", "## Activity today", ""]
    out += [f"- {a}: {n}" for a, n in sorted(events.items())] or ["- None"]
    out += ["", "## Requests waiting for approval", ""]
    out += [f"- #{r['id']} {r['employee_id']} wants {r['group_name']}: {r['reason']}" for r in waiting] or ["- None"]
    out += ["", "## Reviews in progress", ""]
    out += [f"- #{r['id']} ({r['kind']}): {r['total'] - r['waiting']} of {r['total']} decided, due {r['due']}"
            f"{' (OVERDUE)' if r['due'] < day else ''}" for r in reviews] or ["- None"]
    out += ["", "## Findings", "", "| Risk | Finding | Account | Detail | Action |", "|---|---|---|---|---|"]
    out += [f"| {f['risk']} | {f['finding']} | {f['account']} | {f['detail']} | {f['action']} |" for f in findings]
    return "\n".join(out) + "\n"


def matrix_workbook(matrix: Matrix, staff: dict[str, Employee]) -> bytes:
    wb = Workbook()
    ws = wb.active
    ws.title = "Access Matrix"
    roles = list(matrix.roles)
    ws.append(["System", "Permission", "Active Directory group", "Owner", "Privileged", *roles])
    for g, info in matrix.groups.items():
        owner = staff[info["owner"]].name if info["owner"] in staff else info["owner"]
        ws.append([info["system"], info["permission"], g, owner, "Yes" if info["privileged"] else "No",
                   *["X" if g in matrix.roles[r] else None for r in roles]])
    for c in ws[1]:
        c.font, c.fill = Font(bold=True, color="FFFFFF"), PatternFill("solid", fgColor="1F3A5F")
        c.alignment = Alignment(wrap_text=True, vertical="center")
    for col, width in zip("ABCDE", (16, 28, 27, 18, 11)):
        ws.column_dimensions[col].width = width
    for row in ws.iter_rows(min_row=2, min_col=5):
        for c in row:
            c.alignment = Alignment(horizontal="center")
    ws.freeze_panes = "D2"
    ws2 = wb.create_sheet("Conflicting Access")
    ws2.append(["Nobody may hold this", "Together with this"])
    for pair in matrix.conflicts:
        ws2.append(pair)
    ws2.column_dimensions["A"].width = ws2.column_dimensions["B"].width = 30
    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()


def _csv(rows: list[dict]) -> bytes:
    if not rows:
        return b""
    buf = io.StringIO()
    w = csv.DictWriter(buf, rows[0].keys())
    w.writeheader()
    w.writerows(rows)
    return buf.getvalue().encode()


def evidence(store: Store, matrix: Matrix, staff: dict[str, Employee], findings: list[dict], today: date, path: str) -> list[str]:
    """One zip for the auditor. MANIFEST.sha256 lets them prove no file was changed afterwards."""
    files = {"daily_report.md": daily(store, findings, today).encode(), "findings.csv": _csv(findings),
             "access_matrix.xlsx": matrix_workbook(matrix, staff)}
    for t in ("audit", "requests", "approvals", "reviews", "review_items"):
        files[f"{t}.csv"] = _csv([dict(r) for r in store.rows(f"SELECT * FROM {t}")])
    files["MANIFEST.sha256"] = "".join(f"{hashlib.sha256(b).hexdigest()}  {n}\n" for n, b in sorted(files.items())).encode()
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        for n, b in files.items():
            z.writestr(n, b)
    return list(files)

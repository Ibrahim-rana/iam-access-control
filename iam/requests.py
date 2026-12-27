"""Access requests: nothing extra is granted without the right people approving it."""
from __future__ import annotations

from datetime import date

from .config import Employee, Matrix
from .store import Store, now


class RequestError(ValueError):
    pass


def stages(matrix: Matrix, group: str) -> list[str]:
    return ["manager", "owner"] + (["security"] if matrix.is_privileged(group) else [])


def _approvers(stage: str, req, staff: dict[str, Employee], matrix: Matrix) -> set[str]:
    if stage == "manager":
        manager = staff[req["employee_id"]].manager_id
        return {manager} if manager else set(matrix.security_team)
    if stage == "owner":
        return {matrix.groups[req["group_name"]]["owner"]}
    return set(matrix.security_team)


def create(store: Store, matrix: Matrix, staff: dict[str, Employee], employee: str, group: str, reason: str,
           by: str, expires: date | None, today: date) -> int:
    if employee not in staff or not staff[employee].works_here(today):
        raise RequestError(f"{employee} is not a current employee")
    if group not in matrix.groups:
        raise RequestError(f"{group} is not in the access matrix")
    if not reason.strip():
        raise RequestError("A business reason is required")
    if matrix.is_privileged(group) and (expires is None or (expires - today).days > 90):
        raise RequestError("Privileged access needs an end date within 90 days")
    if expires and expires <= today:
        raise RequestError("The end date must be in the future")
    held = active_groups(store, employee, today) | matrix.for_role(staff[employee].job_title) | {group}
    if bad := [c for c in matrix.conflicts_in(held) if group in c]:
        raise RequestError(f"Refused: breaks segregation of duties {bad[0]}")
    rid = store.run("INSERT INTO requests(employee_id,group_name,reason,requested_by,created,expires,status) "
                    "VALUES(?,?,?,?,?,?,'pending')", employee, group, reason, by, now(),
                    expires.isoformat() if expires else None)
    store.log(by, "request.created", employee, request=rid, group=group, reason=reason)
    return rid


def decide(store: Store, matrix: Matrix, staff: dict[str, Employee], rid: int, approver: str, approve: bool,
           today: date) -> str:
    """Records one decision for the next open stage. Returns the request's new status."""
    req = store.one("SELECT * FROM requests WHERE id=?", rid)
    if not req or req["status"] != "pending":
        raise RequestError(f"Request {rid} is not waiting for approval")
    if approver in (req["employee_id"], req["requested_by"]):
        raise RequestError("Nobody can approve access for themselves or a request they raised")
    if approver not in staff or not staff[approver].works_here(today):
        raise RequestError(f"{approver} is not a current employee")
    done = {r["stage"]: r["approver"] for r in store.rows("SELECT * FROM approvals WHERE request_id=?", rid)}
    todo = [s for s in stages(matrix, req["group_name"]) if s not in done]
    stage = todo[0]
    if approver not in _approvers(stage, req, staff, matrix):
        raise RequestError(f"{approver} cannot approve the {stage} stage")
    if stage == "security" and approver in done.values():
        raise RequestError("The security approval must come from someone who has not approved already")
    store.run("INSERT INTO approvals VALUES(?,?,?,?,?)", rid, stage, approver, "approve" if approve else "reject", now())
    status = "rejected" if not approve else "approved" if len(todo) == 1 else "pending"
    store.run("UPDATE requests SET status=? WHERE id=?", status, rid)
    store.log(approver, f"request.{'approved' if approve else 'rejected'}", req["employee_id"],
              request=rid, stage=stage, group=req["group_name"])
    return status


def active_groups(store: Store, employee: str, today: date) -> set[str]:
    """Extra access that is approved, delivered and not past its end date."""
    return {r["group_name"] for r in store.rows(
        "SELECT * FROM requests WHERE employee_id=? AND status='active' AND (expires IS NULL OR expires>?)",
        employee, today.isoformat())}

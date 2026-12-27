import csv
import zipfile
from dataclasses import replace
from datetime import datetime, timedelta, timezone

import pytest
import yaml

from iam import checks, lifecycle, reports, requests, reviews
from iam.config import Matrix

from .conftest import TODAY


# ---------- access matrix
def test_matrix_refuses_a_role_that_breaks_segregation_of_duties():
    data = yaml.safe_load(open("config/access_matrix.yaml"))
    data["roles"]["Teller"].append("APP-CoreBank-Approver")
    with pytest.raises(ValueError, match="segregation"):
        Matrix(data)


def test_matrix_refuses_automatic_privileged_access():
    data = yaml.safe_load(open("config/access_matrix.yaml"))
    data["roles"]["IT Manager"].append("PRIV-Server-Admin")
    with pytest.raises(ValueError, match="must be requested"):
        Matrix(data)


# ---------- joiners, movers, leavers
def test_joiner_gets_exactly_the_role_and_running_twice_changes_nothing(ready, store, matrix, staff):
    assert ready.data["sara.haddad"].groups == {"APP-Email-User", "APP-CoreBank-Teller"}
    assert lifecycle.sync(ready, store, matrix, staff, TODAY, "test") == []


def test_dry_run_changes_nothing(ad, store, matrix, staff):
    assert len(lifecycle.sync(ad, store, matrix, staff, TODAY, "test", dry_run=True)) == 13
    assert ad.data == {}


def test_future_joiner_waits_until_the_start_date(ad, store, matrix, staff):
    staff["E1001"] = replace(staff["E1001"], start=TODAY + timedelta(days=1))
    lifecycle.sync(ad, store, matrix, staff, TODAY, "test")
    assert "sara.haddad" not in ad.data


def test_mover_loses_old_access(ready, store, matrix, staff):
    staff["E1001"] = replace(staff["E1001"], job_title="Branch Manager")
    lifecycle.sync(ready, store, matrix, staff, TODAY, "test")
    groups = ready.data["sara.haddad"].groups
    assert "APP-CoreBank-Teller" not in groups and "APP-CoreBank-Approver" in groups


def test_leaver_is_disabled_on_the_last_day(ready, store, matrix, staff):
    staff["E1001"] = replace(staff["E1001"], end=TODAY)
    lifecycle.sync(ready, store, matrix, staff, TODAY, "test")
    a = ready.data["sara.haddad"]
    assert not a.enabled and not a.groups and "Leavers" in a.dn


def test_broken_hr_file_does_not_lock_everyone_out(ready, store, matrix, staff):
    gone = {k: replace(v, end=TODAY) for k, v in staff.items()}
    with pytest.raises(lifecycle.SafetyStop):
        lifecycle.sync(ready, store, matrix, gone, TODAY, "test")
    assert all(a.enabled for a in ready.data.values())


def test_two_people_with_the_same_name_get_different_usernames(staff):
    assert lifecycle.make_username(staff["E1001"], {"sara.haddad"}) == "sara.haddad2"


# ---------- requests
def ask(store, matrix, staff, emp="E1008", group="PRIV-Server-Admin", by="E1008", until=TODAY + timedelta(days=30)):
    return requests.create(store, matrix, staff, emp, group, "Patch weekend", by, until, TODAY)


def test_privileged_request_needs_three_people(ready, store, matrix, staff):
    staff["E1008"] = replace(staff["E1008"], manager_id="E1005")
    rid = ask(store, matrix, staff)
    assert requests.decide(store, matrix, staff, rid, "E1005", True, TODAY) == "pending"
    assert requests.decide(store, matrix, staff, rid, "E1009", True, TODAY) == "pending"
    assert lifecycle.deliver(ready, store, matrix, staff, TODAY, "test") == []
    assert requests.decide(store, matrix, staff, rid, "E1011", True, TODAY) == "approved"
    lifecycle.deliver(ready, store, matrix, staff, TODAY, "test")
    assert "PRIV-Server-Admin" in ready.data["bilal.aziz"].groups


def test_nobody_approves_their_own_request(ready, store, matrix, staff):
    rid = ask(store, matrix, staff, by="E1009")
    with pytest.raises(requests.RequestError, match="themselves"):
        requests.decide(store, matrix, staff, rid, "E1009", True, TODAY)


def test_the_wrong_person_cannot_approve(ready, store, matrix, staff):
    with pytest.raises(requests.RequestError, match="cannot approve"):
        requests.decide(store, matrix, staff, ask(store, matrix, staff), "E1002", True, TODAY)


def test_privileged_access_must_have_an_end_date(store, matrix, staff):
    with pytest.raises(requests.RequestError, match="end date"):
        ask(store, matrix, staff, until=None)


def test_conflicting_request_is_refused(store, matrix, staff):
    with pytest.raises(requests.RequestError, match="segregation"):
        ask(store, matrix, staff, emp="E1004", group="APP-Payments-Release", by="E1004", until=None)


def test_access_ends_on_its_end_date(ready, store, matrix, staff):
    rid = ask(store, matrix, staff, emp="E1001", group="APP-CoreBank-ReadOnly", by="E1001")
    requests.decide(store, matrix, staff, rid, "E1002", True, TODAY)     # manager
    requests.decide(store, matrix, staff, rid, "E1002", True, TODAY)     # also owns the system
    lifecycle.deliver(ready, store, matrix, staff, TODAY, "test")
    assert "APP-CoreBank-ReadOnly" in ready.data["sara.haddad"].groups
    lifecycle.deliver(ready, store, matrix, staff, TODAY + timedelta(days=30), "test")
    assert "APP-CoreBank-ReadOnly" not in ready.data["sara.haddad"].groups


# ---------- checks
def kinds(ready, store, matrix, staff, apis):
    return {(f["finding"], f["account"]) for f in checks.run(ready, store, matrix, staff, apis, TODAY)}


def test_a_clean_directory_has_no_people_findings(ready, store, matrix, staff):
    assert kinds(ready, store, matrix, staff, []) == set()


def test_checks_find_each_problem(ready, store, matrix, staff, apis):
    old = datetime(2026, 6, 1, tzinfo=timezone.utc)
    ready.data["yusuf.demir"].last_logon = old
    ready.data["lina.mansour"].employee_id = ""
    ready.data["pete"] = replace(ready.data["peter.costa"], username="pete")
    ready.data["ravi.menon"].groups.add("APP-Payments-Release")
    ready.data["svc-legacy"] = replace(ready.data["peter.costa"], username="svc-legacy", employee_id="")
    ready.privileged["Domain Admins"] = {"bilal.aziz", "Administrator"}
    found = kinds(ready, store, matrix, staff, apis)
    assert {("Dormant account", "yusuf.demir"), ("Orphaned account", "lina.mansour"),
            ("Duplicate accounts", "pete, peter.costa"), ("Conflicting access", "ravi.menon"),
            ("Access without approval", "ravi.menon"), ("Undocumented service account", "svc-legacy"),
            ("Unapproved domain privilege", "bilal.aziz"), ("API review overdue", "svc-accounts")} <= found
    assert ("Unapproved domain privilege", "Administrator") not in found


# ---------- reviews
def fill(path, decide):
    rows = list(csv.DictReader(open(path)))
    for r in rows:
        r["decision"], r["comment"] = decide(r)
    with open(path, "w", newline="") as f:
        w = csv.DictWriter(f, reviews.FIELDS)
        w.writeheader()
        w.writerows(rows)
    return {r["reviewer"] for r in rows}


def test_access_review_end_to_end(ready, store, matrix, staff, tmp_path):
    ready.data["ravi.menon"].groups.add("APP-Payments-Release")
    rid = reviews.start(ready, store, matrix, staff, "access", TODAY, "test")
    path = str(tmp_path / "review.csv")
    reviews.export(ready, store, rid, path)
    with pytest.raises(reviews.ReviewError, match="Still waiting"):
        reviews.close(ready, store, rid, "test")
    people = fill(path, lambda r: ("revoke", "Not in role") if r["access"] == "APP-Payments-Release"
                  and r["username"] == "ravi.menon" else ("keep", ""))
    for reviewer in people:
        reviews.record(store, rid, path, reviewer)
    assert reviews.close(ready, store, rid, "test")["revoked"] == 1
    assert ready.data["ravi.menon"].groups == {"APP-Email-User", "APP-Payments-Create"}


def test_nobody_reviews_their_own_access(ready, store, matrix, staff):
    rid = reviews.start(ready, store, matrix, staff, "account", TODAY, "test")
    for i in store.rows("SELECT * FROM review_items WHERE review_id=?", rid):
        assert ready.data[i["username"]].employee_id != i["reviewer"]


def test_changed_review_file_is_refused(ready, store, matrix, staff, tmp_path):
    rid = reviews.start(ready, store, matrix, staff, "account", TODAY, "test")
    path = str(tmp_path / "r.csv")
    reviews.export(ready, store, rid, path)
    rows = open(path).read().replace("sara.haddad", "omar.khalil").replace(",Account,E1002,,", ",Account,E1002,keep,")
    open(path, "w").write(rows)
    with pytest.raises(reviews.ReviewError, match="does not match"):
        reviews.record(store, rid, path, "E1002")


# ---------- evidence
def test_edited_audit_log_is_detected(ready, store):
    assert store.verify_audit()[0]
    store.run("UPDATE audit SET actor='someone.else' WHERE id=3")
    assert not store.verify_audit()[0]


def test_deleted_audit_entry_is_detected(ready, store):
    store.run("DELETE FROM audit WHERE id=3")
    assert not store.verify_audit()[0]


def test_evidence_pack_matches_its_manifest(ready, store, matrix, staff, tmp_path):
    import hashlib
    path = str(tmp_path / "e.zip")
    reports.evidence(store, matrix, staff, [], TODAY, path)
    with zipfile.ZipFile(path) as z:
        for line in z.read("MANIFEST.sha256").decode().splitlines():
            digest, name = line.split("  ")
            assert hashlib.sha256(z.read(name)).hexdigest() == digest


def test_hr_file_with_a_repeated_id_is_refused(tmp_path):
    from iam.config import load_staff
    text = open("data/hr_staff.csv").read()
    (tmp_path / "hr.csv").write_text(text + text.splitlines()[1] + "\n")
    with pytest.raises(ValueError, match="twice"):
        load_staff(str(tmp_path / "hr.csv"))

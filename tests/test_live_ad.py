"""Runs the whole story against a real domain controller. Skipped unless AD_PASSWORD is set.

    sudo bash lab/setup_ad.sh && AD_PASSWORD='Lab-Only-Passw0rd!' pytest
"""
import os
import subprocess
import sys
from dataclasses import replace
from datetime import date, timedelta

import ldap3
import pytest

from iam import checks, lifecycle, requests
from iam.cli import main
from iam.config import Matrix, Settings, load_apis, load_staff
from iam.directory import ActiveDirectory
from iam.store import Store

pytestmark = pytest.mark.skipif(not os.getenv("AD_PASSWORD"), reason="needs the lab domain")


def can_sign_in(username: str, password: str) -> bool:
    ad = ActiveDirectory(Settings())
    c = ldap3.Connection(ad.c.server, f"{username}@{ad.domain}", password)
    return c.bind()


def test_full_story(tmp_path, monkeypatch):
    db = str(tmp_path / "live.db")
    monkeypatch.setenv("IAM_DB", db)
    today = date.today()
    cfg, store = Settings(), Store(db)
    matrix, staff, apis = Matrix.load(cfg.matrix), load_staff(cfg.hr), load_apis(cfg.apis)
    ad = ActiveDirectory(cfg)

    # Joiners
    assert main(["setup"]) == 0
    lifecycle.sync(ad, store, matrix, staff, today, "test")
    assert lifecycle.sync(ad, store, matrix, staff, today, "test") == []
    assert ad.accounts()["sara.haddad"].groups == {"APP-Email-User", "APP-CoreBank-Teller"}

    # Planted problems are found, including the admin hidden inside another group
    subprocess.run([sys.executable, "lab/break_things.py"], check=True, env={**os.environ, "PYTHONPATH": "."})
    found = {(f["finding"], f["account"]) for f in checks.run(ad, store, matrix, staff, apis, today)}
    assert {("Orphaned account", "temp.contractor"), ("Dormant account", "yusuf.demir"),
            ("Duplicate accounts", "pete.costa, peter.costa"), ("Conflicting access", "ravi.menon"),
            ("Unapproved domain privilege", "bilal.aziz"), ("Undocumented service account", "svc-legacy"),
            ("Service account differs from the register", "svc-accounts")} <= found

    # Request, approve, deliver, expire
    end = today + timedelta(days=30)
    rid = requests.create(store, matrix, staff, "E1003", "APP-CoreBank-ReadOnly", "Month end cover", "E1003", end, today)
    requests.decide(store, matrix, staff, rid, "E1002", True, today)
    requests.decide(store, matrix, staff, rid, "E1002", True, today)
    lifecycle.deliver(ad, store, matrix, staff, today, "test")
    assert "APP-CoreBank-ReadOnly" in ad.accounts()["lina.mansour"].groups
    lifecycle.deliver(ad, store, matrix, staff, end, "test")
    assert "APP-CoreBank-ReadOnly" not in ad.accounts()["lina.mansour"].groups

    # Mover and same-day leaver
    staff["E1001"] = replace(staff["E1001"], job_title="Payments Officer", department="Payments")
    staff["E1010"] = replace(staff["E1010"], end=today)
    lifecycle.sync(ad, store, matrix, staff, today, "test")
    accounts = ad.accounts()
    assert accounts["sara.haddad"].groups == {"APP-Email-User", "APP-Payments-Create"}
    assert not accounts["yusuf.demir"].enabled and not accounts["yusuf.demir"].groups
    assert "OU=Leavers" in accounts["yusuf.demir"].dn

    # A disabled account really cannot sign in
    password = ad.create_service_account("svc-signin", "Test")
    assert can_sign_in("svc-signin", password)
    ad.set_enabled(ad.accounts()["svc-signin"], False)
    assert not can_sign_in("svc-signin", password)

    assert main(["report", "evidence", "--out", str(tmp_path / "evidence.zip")]) == 0
    assert store.verify_audit()[0]

import copy
from datetime import date, datetime, timezone

import pytest

from iam.config import Matrix, load_apis, load_staff
from iam.directory import STAFF_OU, Account
from iam.store import Store

TODAY = date(2026, 12, 27)


class FakeDirectory:
    """Stands in for Active Directory so the rules can be tested without a server."""

    def __init__(self):
        self.data: dict[str, Account] = {}
        self.privileged: dict[str, set[str]] = {}

    def accounts(self):
        return copy.deepcopy(self.data)

    def nested_members(self, group):
        return self.privileged.get(group, set())

    def create_user(self, e, username):
        t = datetime(2026, 12, 20, tzinfo=timezone.utc)
        self.data[username] = Account(username, f"CN={username},OU={STAFF_OU}", e.name, e.id, e.job_title,
                                      e.department, created=t, last_logon=t, password_set=t)
        return "one-time"

    def update_job(self, a, e):
        self.data[a.username].job_title, self.data[a.username].department = e.job_title, e.department

    def add_to_group(self, a, group):
        a.groups.add(group)
        self.data[a.username].groups.add(group)

    def remove_from_group(self, a, group):
        a.groups.discard(group)
        self.data[a.username].groups.discard(group)

    def set_enabled(self, a, enabled):
        self.data[a.username].enabled = a.enabled = enabled

    def scramble_password(self, a):
        self.data[a.username].password_set = datetime.now(timezone.utc)

    def move(self, a, ou):
        self.data[a.username].dn = f"CN={a.username},OU={ou}"


@pytest.fixture
def matrix():
    return Matrix.load("config/access_matrix.yaml")


@pytest.fixture
def staff():
    return load_staff("data/hr_staff.csv")


@pytest.fixture
def apis():
    return load_apis("config/api_inventory.yaml")


@pytest.fixture
def store(tmp_path):
    return Store(str(tmp_path / "iam.db"))


@pytest.fixture
def ad():
    return FakeDirectory()


@pytest.fixture
def ready(ad, store, matrix, staff):
    from iam.lifecycle import sync
    sync(ad, store, matrix, staff, TODAY, "test")
    return ad

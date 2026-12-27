"""Everything that talks to Active Directory, over LDAPS with the server certificate checked."""
from __future__ import annotations

import secrets
import ssl
import string
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

import ldap3
from ldap3.utils.conv import escape_filter_chars
from ldap3.utils.dn import escape_rdn

from .config import Employee, Settings

DISABLED = 0x2               # userAccountControl flags
NORMAL = 0x200
NEVER_EXPIRES = 0x10000
MEMBER_OF_NESTED = "1.2.840.113556.1.4.1941"   # AD rule: follow groups inside groups
STAFF_OU, LEAVERS_OU, SERVICE_OU, GROUPS_OU = "Staff", "Leavers", "Service Accounts", "Access Groups"


class DirectoryError(RuntimeError):
    pass


@dataclass
class Account:
    username: str
    dn: str
    name: str
    employee_id: str = ""
    job_title: str = ""
    department: str = ""
    enabled: bool = True
    never_expires: bool = False
    created: datetime | None = None
    last_logon: datetime | None = None
    password_set: datetime | None = None
    groups: set[str] = field(default_factory=set)

    @property
    def is_service(self) -> bool:
        return self.username.lower().startswith("svc-")


def _time(value) -> datetime | None:
    """AD stores 'never' as 0 or the year 1601."""
    if isinstance(value, datetime) and value.year > 1601:
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    return None


def new_password(length: int = 24) -> str:
    alphabet = string.ascii_letters + string.digits + "!@#%^*-_=+"
    while True:
        p = "".join(secrets.choice(alphabet) for _ in range(length))
        if any(c.islower() for c in p) and any(c.isupper() for c in p) and any(c.isdigit() for c in p):
            return p


class ActiveDirectory:
    def __init__(self, s: Settings):
        if not s.password:
            raise DirectoryError("Set AD_PASSWORD before running this command")
        self.base, self.domain = s.base_dn, s.domain
        tls = ldap3.Tls(validate=ssl.CERT_REQUIRED, ca_certs_file=s.ca_file, valid_names=[s.server_name])
        self.c = ldap3.Connection(
            ldap3.Server(s.host, port=636, use_ssl=True, tls=tls, get_info=ldap3.ALL),
            user=s.user, password=s.password, auto_bind=True)

    # ---- helpers
    def _do(self, ok: bool, what: str) -> None:
        if not ok:
            raise DirectoryError(f"{what}: {self.c.result['description']} {self.c.result['message']}")

    def ou(self, name: str) -> str:
        return f"OU={name},{self.base}"

    def _search(self, query: str, attrs: list[str], base: str | None = None):
        rows = self.c.extend.standard.paged_search(base or self.base, query, attributes=attrs,
                                                   paged_size=500, generator=False)
        return [r for r in rows if r["type"] == "searchResEntry"]

    # ---- reading
    def accounts(self) -> dict[str, Account]:
        attrs = ["sAMAccountName", "displayName", "cn", "employeeID", "title", "department", "userAccountControl",
                 "whenCreated", "lastLogonTimestamp", "pwdLastSet", "memberOf"]
        out = {}
        for r in self._search("(&(objectCategory=person)(objectClass=user))", attrs):
            a = {k: (v if v != [] else "") for k, v in r["attributes"].items()}
            flags = int(a["userAccountControl"])
            member = r["attributes"]["memberOf"] or []
            member = [member] if isinstance(member, str) else member
            out[a["sAMAccountName"]] = Account(
                a["sAMAccountName"], r["dn"], a.get("displayName") or a["cn"], str(a.get("employeeID") or ""),
                str(a.get("title") or ""), str(a.get("department") or ""), not flags & DISABLED,
                bool(flags & NEVER_EXPIRES), _time(a["whenCreated"]), _time(a.get("lastLogonTimestamp")),
                _time(a.get("pwdLastSet")), {dn.split(",")[0][3:] for dn in member})
        return out

    def nested_members(self, group: str) -> set[str]:
        """Everyone who gets the group's power, including through groups inside it."""
        found = self._search(f"(&(objectClass=group)(cn={escape_filter_chars(group)}))", ["cn"])
        if not found:
            return set()
        dn = escape_filter_chars(found[0]["dn"])
        return {r["attributes"]["sAMAccountName"] for r in self._search(
            f"(&(objectCategory=person)(objectClass=user)(memberOf:{MEMBER_OF_NESTED}:={dn}))", ["sAMAccountName"])}

    # ---- changing
    def create_ou(self, name: str) -> None:
        if not self.c.add(self.ou(name), "organizationalUnit") and self.c.result["description"] != "entryAlreadyExists":
            self._do(False, f"Create OU {name}")

    def create_group(self, name: str, description: str) -> None:
        ok = self.c.add(f"CN={escape_rdn(name)},{self.ou(GROUPS_OU)}", "group",
                        {"sAMAccountName": name, "description": description, "groupType": -2147483646})
        if not ok and self.c.result["description"] != "entryAlreadyExists":
            self._do(False, f"Create group {name}")

    def _create(self, username: str, cn: str, ou: str, attrs: dict, flags: int) -> str:
        dn = f"CN={escape_rdn(cn)},{self.ou(ou)}"
        attrs = {"sAMAccountName": username, "userPrincipalName": f"{username}@{self.domain}",
                 "userAccountControl": NORMAL | DISABLED, **{k: v for k, v in attrs.items() if v}}
        self._do(self.c.add(dn, "user", attrs), f"Create {username}")
        password = new_password()
        self._do(self.c.extend.microsoft.modify_password(dn, password), f"Set password for {username}")
        self._do(self.c.modify(dn, {"userAccountControl": [(ldap3.MODIFY_REPLACE, [flags])]}), f"Enable {username}")
        return password

    def create_user(self, e: Employee, username: str) -> str:
        """Returns a one-time password. The user must change it at first sign-in."""
        password = self._create(username, f"{e.name} ({e.id})", STAFF_OU, {
            "givenName": e.first_name, "sn": e.last_name, "displayName": e.name, "employeeID": e.id,
            "title": e.job_title, "department": e.department}, NORMAL)
        self._do(self.c.modify(self.accounts()[username].dn, {"pwdLastSet": [(ldap3.MODIFY_REPLACE, [0])]}),
                 f"Force password change for {username}")
        return password

    def create_service_account(self, username: str, description: str) -> str:
        return self._create(username, username, SERVICE_OU, {"description": description}, NORMAL)

    def update_job(self, a: Account, e: Employee) -> None:
        self._do(self.c.modify(a.dn, {"title": [(ldap3.MODIFY_REPLACE, [e.job_title])],
                                      "department": [(ldap3.MODIFY_REPLACE, [e.department])]}), f"Update {a.username}")

    def _group_dn(self, group: str) -> str:
        found = self._search(f"(&(objectClass=group)(cn={escape_filter_chars(group)}))", ["cn"])
        if not found:
            raise DirectoryError(f"Group {group} does not exist in Active Directory")
        return found[0]["dn"]

    def add_to_group(self, a: Account, group: str) -> None:
        if group not in a.groups:
            self._do(self.c.modify(self._group_dn(group), {"member": [(ldap3.MODIFY_ADD, [a.dn])]}),
                     f"Add {a.username} to {group}")
            a.groups.add(group)

    def remove_from_group(self, a: Account, group: str) -> None:
        if group in a.groups:
            self._do(self.c.modify(self._group_dn(group), {"member": [(ldap3.MODIFY_DELETE, [a.dn])]}),
                     f"Remove {a.username} from {group}")
            a.groups.discard(group)

    def set_enabled(self, a: Account, enabled: bool) -> None:
        flags = NORMAL | (NEVER_EXPIRES if a.never_expires else 0) | (0 if enabled else DISABLED)
        self._do(self.c.modify(a.dn, {"userAccountControl": [(ldap3.MODIFY_REPLACE, [flags])]}),
                 f"{'Enable' if enabled else 'Disable'} {a.username}")
        a.enabled = enabled

    def scramble_password(self, a: Account) -> None:
        self._do(self.c.extend.microsoft.modify_password(a.dn, new_password(40)), f"Reset password of {a.username}")

    def move(self, a: Account, ou: str) -> None:
        rdn = a.dn[: -len(a.dn.split(",", 1)[1]) - 1]
        if not a.dn.endswith(self.ou(ou)):
            self._do(self.c.modify_dn(a.dn, rdn, new_superior=self.ou(ou)), f"Move {a.username}")
            a.dn = f"{rdn},{self.ou(ou)}"


def older_than(when: datetime | None, days: int, now: datetime) -> bool:
    return when is not None and now - when > timedelta(days=days)

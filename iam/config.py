"""Settings from environment variables, plus the access matrix and API register."""
from __future__ import annotations

import csv
import os
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path

import yaml


def _env(name: str, default: str):
    return field(default_factory=lambda: os.getenv(name, default))


@dataclass(frozen=True)
class Settings:
    host: str = _env("AD_HOST", "127.0.0.1")
    server_name: str = _env("AD_SERVER_NAME", "dc1.examplebank.lab")
    base_dn: str = _env("AD_BASE_DN", "DC=examplebank,DC=lab")
    domain: str = _env("AD_DOMAIN", "examplebank.lab")
    user: str = _env("AD_USER", "administrator@examplebank.lab")
    password: str = _env("AD_PASSWORD", "")
    ca_file: str = _env("AD_CA_FILE", "/tmp/iam-lab-ca.pem")
    db: str = _env("IAM_DB", "iam.db")
    matrix: str = _env("IAM_MATRIX", "config/access_matrix.yaml")
    apis: str = _env("IAM_APIS", "config/api_inventory.yaml")
    hr: str = _env("IAM_HR", "data/hr_staff.csv")


@dataclass(frozen=True)
class Employee:
    id: str
    first_name: str
    last_name: str
    department: str
    job_title: str
    manager_id: str
    start: date
    end: date | None

    @property
    def name(self) -> str:
        return f"{self.first_name} {self.last_name}"

    def works_here(self, today: date) -> bool:
        """The end date is the last day, so access goes on that same day."""
        return self.start <= today and (self.end is None or self.end > today)

    def has_left(self, today: date) -> bool:
        return self.end is not None and self.end <= today


def load_staff(path: str) -> dict[str, Employee]:
    staff: dict[str, Employee] = {}
    with open(path, newline="", encoding="utf-8") as f:
        for r in csv.DictReader(f):
            if r["employee_id"] in staff:
                raise ValueError(f"HR file lists {r['employee_id']} twice")
            staff[r["employee_id"]] = Employee(
                r["employee_id"], r["first_name"], r["last_name"], r["department"], r["job_title"],
                r["manager_id"], date.fromisoformat(r["start_date"]),
                date.fromisoformat(r["end_date"]) if r["end_date"] else None)
    return staff


class Matrix:
    """Role-based access control: job title -> Active Directory groups."""

    def __init__(self, data: dict):
        self.groups: dict[str, dict] = data["groups"]
        self.roles: dict[str, list[str]] = data["roles"]
        self.conflicts: list[list[str]] = data["conflicts"]
        self.builtin_privileged: list[str] = data["builtin_privileged"]
        self.builtin_allowed: set[str] = set(data["builtin_allowed"])
        self.security_team: list[str] = data["security_team"]
        self._check()

    @classmethod
    def load(cls, path: str) -> "Matrix":
        return cls(yaml.safe_load(Path(path).read_text(encoding="utf-8")))

    def _check(self) -> None:
        used = {g for gs in self.roles.values() for g in gs} | {g for c in self.conflicts for g in c}
        if unknown := used - self.groups.keys():
            raise ValueError(f"Access matrix uses groups it does not define: {sorted(unknown)}")
        for role, groups in self.roles.items():
            if bad := self.conflicts_in(groups):
                raise ValueError(f"Role {role} breaks segregation of duties: {bad}")
            if any(self.groups[g]["privileged"] for g in groups):
                raise ValueError(f"Role {role} gives privileged access automatically; it must be requested")

    def for_role(self, job_title: str) -> set[str]:
        if job_title not in self.roles:
            raise KeyError(f"No access is defined for the job '{job_title}'")
        return set(self.roles[job_title])

    def conflicts_in(self, groups) -> list[tuple[str, str]]:
        return [(a, b) for a, b in self.conflicts if a in groups and b in groups]

    def is_privileged(self, group: str) -> bool:
        return group in self.builtin_privileged or bool(self.groups.get(group, {}).get("privileged"))


def load_apis(path: str) -> list[dict]:
    return yaml.safe_load(Path(path).read_text(encoding="utf-8")) or []

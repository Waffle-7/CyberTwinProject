"""Canonical role definitions for CyberTwin RBAC.

Three human roles + one service role:
  - owner   : homeowner; full control over their household devices and own data
  - admin   : system admin; manages users, retention, ROPA, system-wide settings
  - analyst : read-only security analyst; views alerts/telemetry, cannot mutate
  - device  : service principal used by edge devices when posting telemetry
"""

from enum import Enum


class Role(str, Enum):
    OWNER = "owner"
    ADMIN = "admin"
    ANALYST = "analyst"
    DEVICE = "device"


HUMAN_ROLES: frozenset[str] = frozenset({Role.OWNER.value, Role.ADMIN.value, Role.ANALYST.value})
ALL_ROLES: frozenset[str] = frozenset(r.value for r in Role)


def is_valid_role(value: str) -> bool:
    return value in ALL_ROLES

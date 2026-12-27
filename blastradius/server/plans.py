import os
import re
from dataclasses import dataclass, replace
from functools import lru_cache
from typing import Literal

from fastapi import HTTPException

from blastradius.server.models import Organization

Feature = Literal["advanced_policy", "sarif", "team", "organization_policy", "audit"]


@dataclass(frozen=True)
class Plan:
    # The code is stored in the database and never changes; people read the name.
    code: str
    name: str
    monthly_price_usd: int | None
    yearly_price_usd: int | None
    projects: int
    analyses_per_month: int
    retention_days: int
    members: int
    advanced_policy: bool = False
    sarif: bool = False
    team: bool = False
    organization_policy: bool = False
    audit: bool = False

    @property
    def limits(self) -> dict[str, int]:
        return {
            "projects": self.projects,
            "analyses_per_month": self.analyses_per_month,
            "retention_days": self.retention_days,
            "members": self.members,
        }

    @property
    def features(self) -> dict[str, bool]:
        return {
            "advanced_policy": self.advanced_policy,
            "sarif": self.sarif,
            "team": self.team,
            "organization_policy": self.organization_policy,
            "audit": self.audit,
            "json": True,
            "markdown": True,
            "payments": False,
            "priority_queue": False,
            "saml": False,
        }


# A pull request counts once a month. A very long one counts once more for each further 20 checks.
CHECKS_PER_CHANGE = 20

PLANS = {
    "free": Plan("free", "Free", 0, None, 1, 75, 30, 3, team=True),
    "pro": Plan("pro", "Starter", 29, 290, 5, 500, 90, 5, advanced_policy=True, sarif=True, team=True),
    "team": Plan("team", "Team", 99, 990, 25, 5000, 365, 25, True, True, True, True, True),
    "enterprise": Plan("enterprise", "Enterprise", None, None, 25, 5000, 365, 25, True, True, True, True, True),
}


@lru_cache(maxsize=8)
def more_checks(text: str) -> dict[str, int]:
    """`BR_MORE_CHECKS`: checks for each month of single workspaces, as `<workspace id>=100,…`."""
    found: dict[str, int] = {}
    for part in (text.split(",") if text.strip() else ()):
        match = re.fullmatch(r"([0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})=([1-9][0-9]{0,5})", part.strip())
        if not match or match[1] in found:
            raise ValueError("BR_MORE_CHECKS must be a list of <workspace id>=<1 to 999999>, separated by commas")
        found[match[1]] = int(match[2])
    return found


def entitlements(org: Organization) -> Plan:
    plan = PLANS.get(org.plan, PLANS["free"])
    if org.plan == "enterprise" and org.plan_limits:
        plan = replace(
            plan,
            projects=org.plan_limits.get("projects", plan.projects),
            analyses_per_month=org.plan_limits.get("analyses_per_month", plan.analyses_per_month),
            retention_days=org.plan_limits.get("retention_days", plan.retention_days),
            members=org.plan_limits.get("members", plan.members),
        )
    # Only ever more than the plan has, and nothing but the number of checks.
    checks = more_checks(os.environ.get("BR_MORE_CHECKS", "")).get(org.id, 0)
    if checks > plan.analyses_per_month:
        plan = replace(plan, analyses_per_month=checks)
    return plan


def require_feature(org: Organization, feature: Feature) -> None:
    if not entitlements(org).features[feature]:
        raise HTTPException(402, f"{feature}_not_entitled")


def catalog() -> dict:
    return {
        "payments_enabled": False,
        "mode": "commercial_beta",
        "plans": [
            {
                "code": plan.code,
                "name": plan.name,
                "monthly_price_usd": plan.monthly_price_usd,
                "yearly_price_usd": plan.yearly_price_usd,
                "price_status": "free" if plan.code == "free" else "proposed",
                "assignment": "signup" if plan.code == "free" else "operator_beta",
                "limits": plan.limits,
                "features": plan.features,
                "configurable": plan.code == "enterprise",
            }
            for plan in PLANS.values()
        ],
    }

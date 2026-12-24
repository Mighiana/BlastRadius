"""Bundled demo scenarios.

Each scenario is a pair of real Terraform directories analysed by the same
engine - nothing about the output is hardcoded. They exist to show that
BlastRadius reasons about reachability rather than pattern-matching one
prepared file.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "examples"


@dataclass(frozen=True)
class Scenario:
    id: str
    title: str
    root_cause: str
    change: str
    before: Path
    after: Path
    limit: str = ""

    @property
    def label(self) -> str:
        return f"{self.title} ({self.root_cause})"


SCENARIOS: List[Scenario] = [
    Scenario(
        id="public_ssh",
        title="Public SSH exposure",
        root_cause="network",
        change='SSH ingress CIDR 10.0.0.0/24 -> 0.0.0.0/0',
        before=EXAMPLES / "safe",
        after=EXAMPLES / "vulnerable",
        limit="It shows that the port is open, not whether the server accepts a login.",
    ),
    Scenario(
        id="broad_iam",
        title="Overly broad IAM permission",
        root_cause="identity",
        change='IAM policy s3:PutObject on one bucket -> s3:* on "*"',
        before=EXAMPLES / "scenarios" / "broad_iam" / "before",
        after=EXAMPLES / "scenarios" / "broad_iam" / "after",
        limit="Organization rules and permission boundaries in the account are not visible here.",
    ),
    Scenario(
        id="public_bucket",
        title="Public sensitive S3 bucket",
        root_cause="storage",
        change='Bucket ACL private -> public-read',
        before=EXAMPLES / "scenarios" / "public_bucket" / "before",
        after=EXAMPLES / "scenarios" / "public_bucket" / "after",
        limit="An account-wide S3 public access block could still prevent this; it is not in these files.",
    ),
]


def _extra(scenario_id: str, title: str, root_cause: str, change: str, limit: str) -> Scenario:
    folder = EXAMPLES / "scenarios" / scenario_id
    return Scenario(scenario_id, title, root_cause, change, folder / "before", folder / "after", limit)


# The website shows these as well. They do not all end in BLOCK CHANGE.
WEB_SCENARIOS: List[Scenario] = [
    *SCENARIOS,
    _extra("role_trust", "Role anyone can assume", "identity", 'Trusted principal: EC2 service -> "*"',
           "Whether somebody used the role is not visible in Terraform."),
    _extra("kms_key", "Encryption key open to everyone", "identity", 'kms:Decrypt principal: one role -> "*"',
           "Reading data also needs access to the encrypted data itself."),
    _extra("public_database", "Database with a public address", "network", "publicly_accessible: false -> true",
           "The security group still limits who can connect, so a person has to decide."),
    _extra("unknown_range", "Address range set somewhere else", "unknown",
           'cidr_blocks: ["10.0.0.0/24"] -> var.office_ranges',
           "The value is not in the files. It may be fine, but that cannot be checked."),
    _extra("instance_size", "Larger server", "none", "instance_type: t3.micro -> t3.large",
           "Cost and performance are not checked."),
]


def get(scenario_id: str) -> Optional[Scenario]:
    return next((s for s in SCENARIOS if s.id == scenario_id), None)


def by_dirs(before: Path, after: Path) -> Optional[Scenario]:
    """Identify which bundled scenario a directory pair corresponds to, if any."""
    for scenario in SCENARIOS:
        try:
            if scenario.before.samefile(before) and scenario.after.samefile(after):
                return scenario
        except OSError:
            continue
    return None

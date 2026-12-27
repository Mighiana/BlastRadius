from __future__ import annotations

import json
import re
import string
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, JsonValue, StringConstraints, field_validator, model_validator


def email_identity(value: str) -> str | None:
    if (
        not 3 <= len(value) <= 320
        or not value.isprintable()
        or not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", value)
    ):
        return None
    return value.translate(str.maketrans(string.ascii_uppercase, string.ascii_lowercase))


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class OrganizationInput(StrictModel):
    name: str = Field(min_length=1, max_length=100)

    @field_validator("name")
    @classmethod
    def valid_name(cls, value: str) -> str:
        if any(ord(c) < 32 or ord(c) == 127 for c in value):
            raise ValueError("invalid name")
        return value


class ProjectSettings(OrganizationInput):
    description: str = Field(default="", max_length=2000)
    repository: str = Field(
        default="", max_length=255, pattern=r"^(|[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)$"
    )
    repository_provider: Literal["manual", "github"] = "manual"
    default_branch: str = Field(default="main", min_length=1, max_length=120)
    environment: str = Field(default="", max_length=100)
    terraform_root: str = Field(default=".", min_length=1, max_length=255)

    @field_validator("default_branch", "environment", "terraform_root")
    @classmethod
    def safe_metadata(cls, value: str) -> str:
        if any(ord(c) < 32 or ord(c) == 127 for c in value):
            raise ValueError("invalid metadata")
        return value

    @field_validator("terraform_root")
    @classmethod
    def safe_root(cls, value: str) -> str:
        if (
            value.startswith(("/", "\\"))
            or ":" in value
            or "\\" in value
            or ".." in value.split("/")
        ):
            raise ValueError("repository relative path required")
        return value


class ProjectInput(ProjectSettings):
    organization_id: str = Field(min_length=1, max_length=36)


class ProjectUpdate(ProjectSettings):
    archived: bool = False


class RoleInput(StrictModel):
    role: Literal["owner", "admin", "developer", "viewer"]


class InvitationInput(StrictModel):
    email: str = Field(min_length=3, max_length=320, pattern=r"^[^\s@]+@[^\s@]+\.[^\s@]+$")
    role: Literal["admin", "developer", "viewer"] = "developer"

    @field_validator("email")
    @classmethod
    def normalize_email(cls, value: str) -> str:
        identity = email_identity(value)
        if identity is None:
            raise ValueError("invalid email")
        return identity


class AcceptInvitation(StrictModel):
    token: str = Field(min_length=43, max_length=43, pattern=r"^[A-Za-z0-9_-]+$")


class GateRules(StrictModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    block_new_critical_paths: bool = True
    block_new_sensitive_exposure: bool = True
    block_public_admin_ports: bool = True
    strict_coverage: bool = False
    # Read by `github_publish.py` alone: it changes the check on GitHub, never a decision.
    review_passes_check: bool = False


class AllowedRules(StrictModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    public_https: bool = True


class ThresholdRules(StrictModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    minimum_security_score: int | None = Field(default=None, ge=0, le=100)


AccountId = Annotated[str, StringConstraints(pattern=r"^\d{12}$")]
OrganizationId = Annotated[str, StringConstraints(pattern=r"^o-[a-z0-9]{10,32}$")]


class TrustRules(StrictModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    own_accounts: list[AccountId] = Field(default_factory=list, max_length=200)
    trusted_accounts: list[AccountId] = Field(default_factory=list, max_length=200)
    trusted_organizations: list[OrganizationId] = Field(default_factory=list, max_length=200)


class NetworkRules(StrictModel):
    """Public network limits; the same rules as `network:` in a policy file."""
    model_config = ConfigDict(extra="forbid", strict=True)
    block_public_ipv4_prefix: int = Field(default=8, ge=8, le=32)
    review_public_ipv4_prefix: int | None = Field(default=23, ge=8, le=32)
    block_public_ipv6_prefix: int = Field(default=16, ge=16, le=128)
    review_public_ipv6_prefix: int | None = Field(default=47, ge=16, le=128)
    trusted_cidrs: list[Annotated[str, StringConstraints(max_length=64)]] = Field(default_factory=list, max_length=200)

    @model_validator(mode="after")
    def _same_rules_as_the_policy_file(self) -> "NetworkRules":
        from blastradius.policy import PolicyError, load_policy_data
        try:
            load_policy_data({"version": 1, "network": self.model_dump()})
        except PolicyError as error:
            raise ValueError(str(error)) from None
        return self


class ReviewedElsewhereRules(StrictModel):
    model_config = ConfigDict(extra="forbid", strict=True, str_strip_whitespace=False)
    services: list[str] = Field(default_factory=list, max_length=20)

    @model_validator(mode="after")
    def _validate_services(self) -> "ReviewedElsewhereRules":
        from blastradius.policy import load_policy_data
        load_policy_data({"reviewed_elsewhere": self.model_dump()})
        return self


class PolicyInput(StrictModel):
    version: Literal[1] = 1
    gate: GateRules = Field(default_factory=GateRules)
    allowed: AllowedRules = Field(default_factory=AllowedRules)
    thresholds: ThresholdRules = Field(default_factory=ThresholdRules)
    trust: TrustRules = Field(default_factory=TrustRules)
    reviewed_elsewhere: ReviewedElsewhereRules = Field(default_factory=ReviewedElsewhereRules)
    network: NetworkRules = Field(default_factory=NetworkRules)

    def stored(self) -> dict:
        """The rules as they are saved. One that is off is left out, so that an older version can still read them."""
        rules = self.model_dump()
        if not self.reviewed_elsewhere.services:
            del rules["reviewed_elsewhere"]
        if not rules["gate"]["review_passes_check"]:
            del rules["gate"]["review_passes_check"]
        return rules


class EnterpriseLimits(StrictModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    projects: int = Field(ge=1, le=100000)
    analyses_per_month: int = Field(ge=1, le=10000000)
    retention_days: int = Field(ge=1, le=36500)
    members: int = Field(ge=1, le=100000)


MAX_FILE_DIGESTS = 5000


def terraform_file_name(name: str) -> bool:
    """`main.tf`, or a file of a local module relative to the analyzed folder: `../modules/web/main.tf`."""
    steps = name.split("/")
    ups = next((i for i, step in enumerate(steps) if step != ".."), len(steps))
    return (ups <= 8 and 0 < len(steps) - ups <= 10 and len(name) <= 300
            and all(re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,99}", step) and ".." not in step for step in steps[ups:])
            and steps[-1].endswith(".tf") and len(steps[-1]) > 3)


class AnalysisInput(StrictModel):
    model_config = ConfigDict(extra="forbid")

    project_id: str = Field(min_length=1, max_length=36)
    base_label: str = Field(default="baseline", min_length=1, max_length=120)
    candidate_label: str = Field(default="candidate", min_length=1, max_length=120)
    before_files: dict[str, str] | None = None
    after_files: dict[str, str] | None = None
    plan: dict[str, JsonValue] | None = None
    # The change also touches a file that is not sent here and that can give the variables other values.
    values_can_differ: bool = False
    values_file: str = Field(default="", max_length=1024)
    # The change touches no other file than those that are sent here, apart from documents, and Terraform reads none of them as data.
    # None for an upload: nobody looked.
    same_files: bool | None = None
    # The other files of the repository on both sides, by their path relative to the Terraform folder, with their
    # Git object names: a start script or a command can read one. None for an upload: nobody looked.
    before_file_digests: dict[str, str] | None = None
    after_file_digests: dict[str, str] | None = None
    # Every file that a script can read is listed. Otherwise a file that is not listed counts as changed.
    file_digests_complete: bool = True
    file_digests_cut: bool = False
    # The provider lock file of the Terraform folder on both sides, None where it is not there.
    before_lock: str | None = Field(default=None, max_length=262144)
    after_lock: str | None = Field(default=None, max_length=262144)
    locks_read: bool = False
    # Blocking diagnostics collected while reading files (e.g. unfollowed symlinks).
    before_diagnostics: list[dict[str, str]] = Field(default_factory=list)
    after_diagnostics: list[dict[str, str]] = Field(default_factory=list)
    base_ref: str | None = Field(default=None, min_length=1, max_length=120)
    candidate_ref: str | None = Field(default=None, min_length=1, max_length=120)
    base_sha: str | None = Field(default=None, pattern=r"^[0-9a-f]{40}([0-9a-f]{24})?$")
    candidate_sha: str | None = Field(default=None, pattern=r"^[0-9a-f]{40}([0-9a-f]{24})?$")

    @model_validator(mode="after")
    def valid_input(self) -> AnalysisInput:
        if self.plan is not None:
            json.dumps(self.plan, allow_nan=False)
            if self.before_files is not None or self.after_files is not None:
                raise ValueError("provide plan or before_files and after_files")
            if "planned_values" not in self.plan and "resource_changes" not in self.plan:
                raise ValueError("plan must be Terraform show -json output")
        elif not self.before_files or not self.after_files:
            raise ValueError("provide nonempty before_files and after_files")
        for files in (self.before_files, self.after_files):
            if files and all("/" in name for name in files):
                raise ValueError("provide at least one .tf file outside a module folder")
            for name, text in (files or {}).items():
                if not terraform_file_name(name):
                    raise ValueError("only simple .tf filenames, also in folders of local modules, are allowed")
                if "\x00" in text:
                    raise ValueError("NUL bytes are not accepted")
        for digests in (self.before_file_digests, self.after_file_digests):
            if digests is not None and (len(digests) > MAX_FILE_DIGESTS or any(
                    not 0 < len(path) <= 1024 or "\x00" in path or len(digest) > 80 for path, digest in digests.items())):
                raise ValueError("file digests exceed the limits")
        for extra in (self.before_diagnostics, self.after_diagnostics):
            if len(extra) > 128 or any(
                not isinstance(item, dict)
                or set(item) - {"code", "message", "source_file"}
                or any(not isinstance(v, str) or len(v) > 512 or "\x00" in v for v in item.values())
                for item in extra
            ):
                raise ValueError("diagnostics exceed the limits")
        return self


class WorkerInput(StrictModel):
    analysis: AnalysisInput
    policy_snapshot: dict[str, JsonValue] | None = None

"""Normalized data model shared by every BlastRadius stage.

Terraform is messy and provider-specific. Everything downstream of the parser
works on these small, boring dataclasses instead, which keeps the graph builder
and the security rules readable.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional


class NodeType(str, Enum):
    """The node kinds in the simplified BlastRadius attack graph."""

    INTERNET = "INTERNET"
    SECURITY_GROUP = "SECURITY_GROUP"
    EC2 = "EC2"
    IAM_ROLE = "IAM_ROLE"
    S3_BUCKET = "S3_BUCKET"
    SENSITIVE_DATA = "SENSITIVE_DATA"


class Relationship(str, Enum):
    """Why an edge exists between two nodes."""

    INGRESS_ALLOWS = "INGRESS_ALLOWS"
    PUBLIC_ACCESS = "PUBLIC_ACCESS"
    PUBLIC_TRUST = "PUBLIC_TRUST"
    PROTECTS = "PROTECTS"
    ASSUMES_ROLE = "ASSUMES_ROLE"
    CAN_ACCESS = "CAN_ACCESS"
    CONTAINS = "CONTAINS"


class Risk(str, Enum):
    """Coarse severity buckets used for colouring and sorting."""

    NONE = "NONE"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"

    @property
    def rank(self) -> int:
        return _RISK_ORDER.index(self)

    @classmethod
    def max(cls, *risks: "Risk") -> "Risk":
        return max(risks, key=lambda r: r.rank) if risks else cls.NONE


_RISK_ORDER = [Risk.NONE, Risk.LOW, Risk.MEDIUM, Risk.HIGH, Risk.CRITICAL]


INTERNET_ID = "INTERNET"


@dataclass(frozen=True)
class Diagnostic:
    """A coverage gap, without input values or machine-local filesystem paths."""

    code: str
    message: str
    severity: str = "warning"
    resource: str = ""
    attribute: str = ""
    source_file: str = ""
    blocks_analysis: bool = True
    # The same gap exists on both sides and the change did not touch it (set when two sides are compared).
    inherited: bool = False


@dataclass
class TerraformResource:
    """A single `resource "<type>" "<name>"` block, with values normalized."""

    type: str
    name: str
    attributes: Dict[str, Any] = field(default_factory=dict)
    source_file: Optional[str] = None
    # Full address when the resource is inside a module or is indexed.
    module_address: str = ""

    @property
    def address(self) -> str:
        """The Terraform address, e.g. `aws_instance.web_server`."""
        return self.module_address or f"{self.type}.{self.name}"

    def get(self, key: str, default: Any = None) -> Any:
        return self.attributes.get(key, default)

    def tags(self) -> Dict[str, Any]:
        tags = self.attributes.get("tags") or {}
        return tags if isinstance(tags, dict) else {}


@dataclass
class ParsedConfig:
    """All resources parsed from one Terraform source (directory or plan JSON)."""

    resources: List[TerraformResource] = field(default_factory=list)
    source_dir: Optional[str] = None
    # Resource types present in the input but outside the modelled coverage.
    # Reported rather than silently dropped, so users know the scope limit.
    unsupported: List[str] = field(default_factory=list)
    diagnostics: list[Diagnostic] = field(default_factory=list)
    # Resources outside the attack graph that are still checked, one at a time,
    # for direct exposure. Most stay listed in `unsupported`.
    exposure_resources: List[TerraformResource] = field(default_factory=list)
    # {(address, attribute): {variable: fingerprint}} for defaults that were assumed.
    assumed_defaults: dict[tuple[str, str], dict[str, str]] = field(default_factory=dict)
    # {address: type} of every managed resource and module call in the input,
    # including unsupported ones. None when the config was built by hand.
    inventory: Optional[dict[str, str]] = None
    # Literal `moved` blocks: {old address: new address}.
    moved: dict[str, str] = field(default_factory=dict)
    # Short names of module and indexed plan resources: {alias: real address}. See plan_addresses.
    aliases: dict[str, str] = field(default_factory=dict)
    # Raw text of every variable, local, data block and resource by name, for
    # comparing two versions of one expression. None when the input has no source (plans).
    definitions: Optional[dict[str, str]] = None
    # {address: parser.blocks.Block} for every block of an HCL input. None for plans.
    blocks: Optional[dict[str, Any]] = None
    # {variable: the variable files that set it}, "*" for files that cannot be read as variables.
    variable_files: dict[str, list[str]] = field(default_factory=dict)
    # The folders of the local modules that were not put in place.
    unread_folders: set[str] = field(default_factory=set)
    # {address: fingerprint} of blocks that make Terraform run a command or program.
    commands: dict[str, str] = field(default_factory=dict)
    # {address: digest} of resources whose settings are not evaluated (parser.tracked).
    tracked: dict[str, str] = field(default_factory=dict)
    # A plan in which nothing but settings without any effect on reachability changes (parser.harmless).
    harmless_change: bool = False
    tags_change: bool = True   # whether such a plan changes tags, or could

    replacements: dict[str, list[str]] = field(default_factory=dict)
    aws_provider_major: Optional[int] = None
    # {address: type} of plan resources that a `removed` block keeps in AWS without managing them.
    forgotten: dict[str, str] = field(default_factory=dict)

    @property
    def managed(self) -> dict[str, str]:
        """Managed resources and module calls; variables, data and providers do not count."""
        if self.inventory is not None:
            return self.inventory
        return {
            r.module_address or r.address: r.type
            for r in [*self.resources, *self.exposure_resources] if not r.type.startswith("data.")
        }

    @property
    def complete(self) -> bool:
        return not any(d.blocks_analysis for d in self.diagnostics)

    def of_type(self, *types: str) -> List[TerraformResource]:
        return [r for r in self.resources if r.type in types]

    def by_address(self, address: str) -> Optional[TerraformResource]:
        return next((r for r in self.resources if r.address == address), None)


@dataclass
class ResourceNode:
    """A node in the attack graph."""

    id: str
    type: NodeType
    name: str
    attributes: Dict[str, Any] = field(default_factory=dict)
    sensitive: bool = False
    risk: Risk = Risk.NONE

    @property
    def label(self) -> str:
        return self.name


@dataclass
class GraphEdge:
    """A directed edge in the attack graph, with a human-readable reason.

    `terraform_resource` and `evidence` make an edge auditable: which resource
    block created this relationship, and the specific configuration that proves
    it. Both are optional so edges remain cheap to construct.
    """

    source: str
    target: str
    relationship: Relationship
    reason: str
    risk: Risk = Risk.LOW
    terraform_resource: str = ""
    evidence: str = ""
    # Structured facts about the edge (ports, cidr, ...) for policy decisions
    # that must not rely on parsing the human-readable reason.
    metadata: Dict[str, Any] = field(default_factory=dict)
    confidence: str = "modeled"
    category: str = "reachability"
    source_file: str = ""
    remediation: str = ""


@dataclass
class AttackPath:
    """A concrete Internet-to-resource route through the graph."""

    nodes: List[str]
    edges: List[GraphEdge]
    severity: Risk = Risk.HIGH
    explanation: str = ""
    reaches_sensitive: bool = False

    @property
    def key(self) -> str:
        """Stable identity used for before/after path diffing."""
        return " -> ".join(self.nodes)

    def __len__(self) -> int:
        return len(self.nodes)

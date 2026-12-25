"""Parts of a plan that Terraform leaves alone and that nothing in the change is connected to.

The engine does not read every AWS type. A load balancer that nobody touched would
otherwise ask for review of every change in the same project. `unchanged_parts` names the
resources that Terraform does not change and that no changed resource can reach through
the links below, over any number of steps, and the types that have only such resources:

* an id, ARN, name or address of one that stands in the settings of the other;
* an id, ARN or role name that both mention, of something outside this project;
* a permission with a wildcard that can cover the other;
* for values not known until apply, what the configuration refers to.

Such a gap was there before the change and the change cannot have moved it. Every doubt
answers "connected". It answers nothing at all when the change opens a new address range,
because a range reaches resources that no setting names.
"""

from __future__ import annotations

import json
import re
from fnmatch import fnmatchcase
from typing import Any, Iterable, Iterator, Mapping, NamedTuple, Optional

from blastradius.parser.plan_addresses import _references, _segments, parse_address, without_keys

AWS_POLICY = re.compile(r"arn:aws[\w-]*:iam::aws:policy/([\w+=,.@/-]+)")
MAX_RESOURCES = 5000
_MAX_PIECES = 400   # per text; a longer one gives up
_MAX_PARTS = 8      # of a name in the middle of a text, such as a.fifo in sqs://a.fifo/first

# Settings by which another resource can name this one.
_NAMES = ("id", "arn", "name", "bucket", "key_id", "unique_id", "url", "endpoint", "address", "dns_name",
          "domain_name", "private_ip", "public_ip", "ipv6_address", "private_dns", "public_dns", "function_name",
          "function_url", "invoke_arn", "qualified_arn", "bucket_domain_name", "bucket_regional_domain_name",
          "website_endpoint", "identifier", "cluster_identifier", "reader_endpoint", "arn_suffix",
          "primary_network_interface_id", "resource_id", "allocation_id")
_KEYS = frozenset({"aws_kms_key", "aws_kms_replica_key", "aws_kms_external_key", "aws_kms_replica_external_key"})
# Nearly everything stands in the same network. That alone does not connect two resources.
_HUBS = frozenset({"aws_vpc", "aws_subnet"})
_NETWORK = re.compile(r"aws_(vpc(?!_security_group)|subnet|default_|route(?!53)|main_route|internet_gateway|egress_only|"
                      r"nat_gateway|network_|eip|ec2_|vpn_|customer_gateway|dx_|networkfirewall_)")
_GROUP_RULES = {"aws_security_group": ("ingress",), "aws_default_security_group": ("ingress",),
                "aws_security_group_rule": (), "aws_vpc_security_group_ingress_rule": ()}
_RANGES = ("cidr_blocks", "ipv6_cidr_blocks", "cidr_ipv4", "cidr_ipv6", "prefix_list_id", "prefix_list_ids")

_ALL = frozenset({"*"})
# Policies of AWS that reach only these services. Any other one can reach everything.
_AWS_POLICIES = {
    "service-role/AWSLambdaBasicExecutionRole": frozenset(),
    "AWSXRayDaemonWriteAccess": frozenset(),
    "service-role/AmazonECSTaskExecutionRolePolicy": frozenset({"ecr", "logs"}),
    "service-role/AWSLambdaVPCAccessExecutionRole": frozenset({"ec2"}),
    "AmazonEC2ContainerRegistryReadOnly": frozenset({"ecr"}),
}
_SERVICES = (("aws_s3_", "s3"), ("aws_iam_", "iam"), ("aws_sqs_", "sqs"), ("aws_sns_", "sns"), ("aws_kms_", "kms"),
             ("aws_secretsmanager_", "secretsmanager"), ("aws_dynamodb_", "dynamodb"), ("aws_kinesis_stream", "kinesis"),
             ("aws_lambda_", "lambda"), ("aws_cloudwatch_log_", "logs"), ("aws_ecr_", "ecr"), ("aws_db_", "rds"),
             ("aws_security_group", "ec2"), ("aws_vpc", "ec2"), ("aws_instance", "ec2"), ("aws_subnet", "ec2"))
# The same for something this project does not hold. Networks are left out, and so are policies of AWS.
_OUTSIDE = re.compile(r"arn:[\w-]+:(?!iam::aws:)[\w-]+:[\w-]*:\d*:(?!root$)[^*?\s]+|(sg|i|eni|eipalloc|vpce|fs|lt|key)-[0-9a-f]{8,}"
                      r"|(mrk-)?[0-9a-f]{8}(-?[0-9a-f]{4}){3}-?[0-9a-f]{12}|alias/(?!aws/)[\w/-]+")
_OUTSIDE_SETTINGS = frozenset({"role", "roles", "user", "users", "group", "groups", "bucket", "function_name", "kms_key_id", "key_id",
                               "kms_master_key_id", "table_name", "log_group_name", "queue_url", "stream_name", "secret_id"})
# Data sources that only work something out. Any other one can look a resource up by a literal name.
_COMPUTED_DATA = frozenset({"aws_iam_policy_document", "aws_caller_identity", "aws_partition", "aws_region"})
# Every application load balancer has `app` in its ARN. That does not name something called "app".
_BALANCER = re.compile(r"(?:^|/)(?:app|net|gwy)/[^/]+/[0-9a-f]{16}")
# Conditions that do not look at who sends the request.
_ABOUT_THE_REQUEST = frozenset({"aws:securetransport", "s3:tlsversion", "aws:sourceip", "s3:x-amz-server-side-encryption",
                                "s3:x-amz-server-side-encryption-aws-kms-key-id", "s3:x-amz-acl"})
_EC2_ID = re.compile(r"(sg|i|eni|eipalloc|vpce|fs|lt|key)-")
_IDENTITY = re.compile(r"(?:^|[:*?])(?:role|user|group|assumed-role)/")
_VARIABLE = re.compile(r"\$\{[^}]*\}")   # such as ${aws:username} in a policy
_TAG_SETTING = re.compile(r"(?:^|_)tags?(?:_|$)|Tag")   # not `staging` or `etag`
_CHUNK = re.compile(r"[\w:/.@+=-]+")


class _Doubt(Exception):
    """Something cannot be followed, so nothing is called unchanged."""


class _Grant(NamedTuple):
    pattern: str
    services: frozenset[str]


class _Node:
    def __init__(self, entry: Mapping[str, Any]):
        change = entry.get("change") or {}
        self.address = str(entry.get("address"))
        self.type = str(entry.get("type"))
        self.before, self.after = change.get("before"), change.get("after")
        self.unknown = change.get("after_unknown")
        self.changed = (change.get("actions") != ["no-op"] or self.before != self.after
                        or bool(change.get("importing") or entry.get("previous_address") or entry.get("deposed")))
        sides = [side for side in (self.before, self.after) if isinstance(side, dict)]
        self.names = {side[name] for side in sides for name in _NAMES if isinstance(side.get(name), str) and side[name]
                      and (name != "key_id" or self.type in _KEYS)}   # elsewhere it is a key that the resource uses
        self.arns = {name for name in self.names if name.startswith("arn:")}
        self.grants: list[_Grant] = []
        self.pieces: set[str] = set()
        self.patterns: set[str] = set()
        self.outside: set[str] = set()
        self.foreign: set[tuple[str, str, str]] = set()   # text, service and ARN, for permissions with a wildcard
        self.reads_tags = False
        for side in sides:
            self._read({k: v for k, v in side.items() if k not in ("tags", "tags_all")})

    @property
    def tags(self) -> tuple[Any, Any]:
        return tuple((side or {}).get("tags_all") or (side or {}).get("tags") or {}
                     for side in (self.before, self.after))  # type: ignore[return-value]

    def _read(self, value: Any) -> None:
        if isinstance(value, dict):
            if "Statement" in value:
                self.grants.extend(_statements(value["Statement"]))
            for key, item in value.items():
                if item not in (None, "", [], {}, False):
                    self.reads_tags |= bool(_TAG_SETTING.search(str(key)))
                self._text(str(key))
                if key in _OUTSIDE_SETTINGS:
                    self.outside.update(t for t in _texts(item) if t)
                    if "kms" in key or key == "key_id":
                        self.foreign.update((t, "kms", t if t.startswith("arn:") and ":alias/" not in t else "arn:*:kms:*:*:*") for t in _texts(item) if t and "alias/aws/" not in t)
                self._read(item)
        elif isinstance(value, list):
            for item in value:
                self._read(item)
        elif isinstance(value, str):
            self._text(value)
            if value.lstrip()[:1] in ("{", "["):
                try:
                    self._read(json.loads(value))
                except (ValueError, RecursionError):
                    pass

    def _text(self, text: str) -> None:
        if not text:
            return
        self.pieces.add(text)
        whole = text.removesuffix("/*")
        if _OUTSIDE.fullmatch(whole):
            self.outside.add(whole)
            service = "ec2" if _EC2_ID.match(whole) else "kms"
            self.foreign.add((whole, whole.split(":")[2], whole) if whole.startswith("arn:") and ":alias/" not in whole else
                             (whole, service, f"arn:*:{service}:*:*:*"))
            last = re.split(r"[:/]", whole)[-1]
            if whole.startswith("arn:") and not last.isdigit():
                self.outside.add(last)   # another resource can use only the name or the key ID
        self.reads_tags |= "tag:" in text.lower() or "resourcetag" in text.lower() or "principaltag" in text.lower()
        for name in AWS_POLICY.findall(text):
            services = _AWS_POLICIES.get(name, _ALL)
            if services:
                self.grants.append(_Grant("*", services))
        # Also a condition can name a role by a pattern, with or without `arn:` in front.
        pattern = _VARIABLE.sub("*", text)
        if ("*" in pattern or "?" in pattern) and re.search(r"\w", pattern) and not re.search(r"\s", pattern):
            if pattern.startswith("arn:"):
                self.grants.append(_Grant(pattern, _ALL))
            else:
                self.patterns.add(pattern)
        for chunk in _CHUNK.findall(text):
            edges = [i for i, letter in enumerate(chunk) if letter in ":/.=@+"]
            if len(edges) > _MAX_PIECES:
                raise _Doubt
            pieces = {chunk, *(chunk[:i] for i in edges), *(chunk[i + 1:] for i in edges)}
            starts, ends = [0, *(i + 1 for i in edges)], [*edges, len(chunk)]
            pieces |= {chunk[a:b] for n, a in enumerate(starts) for b in ends[n:n + _MAX_PARTS]}
            self.pieces |= pieces - {"app", "net", "gwy"} if _BALANCER.search(chunk) else pieces
        self.pieces.discard("")


def _statements(value: Any) -> Iterator[_Grant]:
    for statement in value if isinstance(value, list) else [value]:
        if not isinstance(statement, dict):
            raise _Doubt
        actions = _texts(statement.get("Action"))
        services = _ALL if "NotAction" in statement else frozenset(a.split(":")[0].lower() for a in actions)
        if any("*" in service or "?" in service for service in services):
            services = _ALL
        if "sts" in services:
            services |= {"iam"}   # AssumeRole names a role
        patterns = ["*"] if "NotResource" in statement else _texts(statement.get("Resource"))
        if _depends_on_the_caller(statement):
            yield _Grant("*", frozenset({"iam"}))
        for pattern in (_VARIABLE.sub("*", p) for p in patterns):
            if "*" in pattern or "?" in pattern:
                yield _Grant(pattern, services)


def _depends_on_the_caller(statement: Mapping[str, Any]) -> bool:
    """Whether a policy on a resource can start or stop applying to a role when that role changes."""
    if "NotPrincipal" in statement:
        return True
    principal = statement.get("Principal")
    callers = _texts(principal.get("AWS") if isinstance(principal, dict) else principal)
    if "*" in callers and statement.get("Effect") != "Deny":
        return True
    conditions = statement.get("Condition") or {}
    if not isinstance(conditions, dict) or not all(isinstance(tests, dict) for tests in conditions.values()):
        return True
    return bool(callers) and any(key.lower() not in _ABOUT_THE_REQUEST for tests in conditions.values() for key in tests)


def _texts(value: Any) -> list[str]:
    return [v for v in (value if isinstance(value, list) else [value]) if isinstance(v, str)]


def _arns(node: _Node) -> set[str]:
    """Its ARNs, also of a new bucket, queue or topic (there the name decides) and of settings of one bucket."""
    if node.arns:
        return node.arns
    for side in (node.after, node.before):
        of_bucket = node.type.startswith("aws_s3_bucket")
        name = side.get("bucket" if of_bucket else "name") if isinstance(side, dict) else None
        if isinstance(name, str) and name and (of_bucket or node.type in ("aws_sqs_queue", "aws_sns_topic")):
            return {name if name.startswith("arn:") else f"arn:*:{node.type.split('_')[1]}:*:*:{name}"}
    return set()


def _matches(arn: str, pattern: str) -> bool:
    """Field by field; a `*` field of the ARN is not known yet and fits everything."""
    fields, wanted = arn.split(":", 5), pattern.split(":", 5)
    return all(field == "*" or fnmatchcase(field, want) for field, want in zip(fields, wanted))


def _covers(grant: _Grant, node: _Node) -> bool:
    """Whether a permission with a wildcard can reach this resource, or something outside the project that it uses."""
    for _, service, arn in node.foreign:
        if (grant.services & {"*", service}) and (grant.pattern == "*" or grant.pattern.count(":") < 5 or (
                _matches(arn, grant.pattern))):
            return True
    arns = _arns(node)
    own = {arn.split(":")[2] for arn in arns if arn.count(":") >= 5}
    if not own:
        own = {service for prefix, service in _SERVICES if node.type.startswith(prefix)}
    if "*" not in grant.services and own and not own & grant.services:
        return False
    if grant.pattern == "*" or not own or grant.pattern.count(":") < 5:
        parts = grant.pattern.split(":")
        named = parts[2] if len(parts) >= 6 else "*"
        return not own or any(fnmatchcase(service, named) for service in own)
    whole = grant.pattern.split("/")[0] if ":s3:" in grant.pattern else grant.pattern
    if not arns:
        return any(fnmatchcase(service, grant.pattern.split(":")[2]) for service in own)
    return any(_matches(arn, whole) or _matches(arn, grant.pattern) for arn in arns)


def _fits(pattern: str, node: _Node) -> bool:
    """Whether a pattern that is not an ARN fits a name of this resource. Of a new one, the ARN is not known yet."""
    if any(fnmatchcase(name, pattern) for name in node.names):
        return True
    if node.arns or pattern.startswith("repo:"):   # the latter names a repository on GitHub
        return False
    last = re.split(r"[:/]", pattern)[-1]
    return ((node.type in ("aws_iam_role", "aws_iam_user") or _IDENTITY.search(pattern) is not None)
            and (not node.names or any(fnmatchcase(name, last) for name in node.names)))


def _opens_a_range(node: _Node) -> bool:
    """Whether the change adds an incoming rule for an address range."""
    blocks = _GROUP_RULES.get(node.type)
    if blocks is None or not isinstance(node.after, dict) or node.after.get("type") == "egress":
        return False

    def rules(side: Any) -> list[Any]:
        if not isinstance(side, dict):
            return []
        found = [rule for name in blocks for rule in side.get(name) or []] if blocks else [
            {k: v for k, v in side.items() if k in _RANGES or k in ("type", "security_group_id", "from_port", "to_port", "protocol", "ip_protocol")}]
        return [rule for rule in found if not isinstance(rule, dict) or any(rule.get(name) for name in _RANGES)]

    unknown = node.unknown if isinstance(node.unknown, dict) else {}
    # A new group without rules has its rules unknown as a whole; a rule with an unknown range is listed.
    for name in blocks or _RANGES:
        mask = unknown.get(name)
        if mask is True and (node.before is not None or not blocks) or _any_unknown(
                [rule.get(r) if isinstance(rule, dict) else rule for rule in mask for r in _RANGES]
                if isinstance(mask, list) and blocks else mask if not blocks else None):
            return True
    old = rules(node.before)
    return any(rule not in old for rule in rules(node.after))


class _Configuration:
    """What the configuration refers to, for values that are not known yet."""

    def __init__(self, root: Mapping[str, Any], nodes: Iterable[_Node]):
        self._root = root
        self._nodes: dict[str, list[str]] = {}
        for node in nodes:
            self._nodes.setdefault(without_keys(node.address), []).append(node.address)

    def references(self, node: _Node) -> set[str]:
        """Resources that the unknown settings of this resource refer to."""
        if not node.changed or not node.unknown:
            return set()
        owner = parse_address(node.address)
        if owner is None:
            raise _Doubt
        path = tuple(name for name, _ in owner.modules)
        resource = self._resource(path, f"{owner.type}.{owner.name}")
        expressions = resource.get("expressions") or {}
        unknown = node.unknown if isinstance(node.unknown, dict) else dict.fromkeys(expressions, True)
        found: set[str] = set()
        for name, mask in unknown.items():
            if _any_unknown(mask) and name in expressions:
                self._follow(_references(expressions[name]), path, resource, found, set())
        return found

    def _module(self, path: tuple[str, ...]) -> Mapping[str, Any]:
        module = self._root
        for name in path:
            inner = ((module.get("module_calls") or {}).get(name) or {}).get("module")
            if not isinstance(inner, dict):
                raise _Doubt
            module = inner
        return module

    def _resource(self, path: tuple[str, ...], address: str) -> Mapping[str, Any]:
        for resource in self._module(path).get("resources") or []:
            if resource.get("address") == address:
                return resource
        raise _Doubt

    def _follow(self, references: Iterable[str], path: tuple[str, ...], owner: Mapping[str, Any],
                found: set[str], seen: set[tuple[tuple[str, ...], str]]) -> None:
        names = list(dict.fromkeys(references))
        for leaf in names:
            if any(other.startswith((f"{leaf}.", f"{leaf}[")) for other in names) or (path, leaf) in seen:
                continue
            seen.add((path, leaf))
            parts = [name for name, _ in _segments(leaf) or []]
            kind = parts[0] if parts else ""
            if kind in ("count", "path", "terraform", "self") or kind == "var" and not path:
                continue
            if kind == "each" and "for_each_expression" in owner:
                self._follow(_references(owner["for_each_expression"]), path, owner, found, seen)
            elif kind == "var" and len(parts) > 1:
                call = (self._module(path[:-1]).get("module_calls") or {}).get(path[-1]) or {}
                self._follow(_references((call.get("expressions") or {}).get(parts[1])), path[:-1], call, found, seen)
            elif kind == "module" and len(parts) > 2:
                child = (*path, parts[1])
                output = (self._module(child).get("outputs") or {}).get(parts[2])
                if not isinstance(output, dict):
                    raise _Doubt
                self._follow(_references(output.get("expression")), child, {}, found, seen)
            elif kind == "data" and len(parts) > 2 and parts[1] in _COMPUTED_DATA:
                data = self._resource(path, ".".join(parts[:3]))
                self._follow(_references(data.get("expressions")), path, data, found, seen)
            elif len(parts) > 1 and "_" in kind:
                address = "".join(f"module.{name}." for name in path) + f"{kind}.{parts[1]}"
                if address not in self._nodes:
                    raise _Doubt
                found.update(self._nodes[address])
            else:
                raise _Doubt   # a local, a lookup or something new: the plan does not say what it holds


def _any_unknown(mask: Any) -> bool:
    if isinstance(mask, dict):
        return any(map(_any_unknown, mask.values()))
    if isinstance(mask, list):
        return any(map(_any_unknown, mask))
    return mask is True


def unchanged_parts(data: Mapping[str, Any]) -> frozenset[str]:
    """Addresses in this plan that stay as they are, with no link to what changes, and types with only those."""
    try:
        return _unchanged_parts(data)
    except (_Doubt, RecursionError):
        return frozenset()


def _unchanged_parts(data: Mapping[str, Any]) -> frozenset[str]:
    # Terraform before 1.8 does not say whether the plan is complete.
    if (data.get("complete") is not True or data.get("deferred_changes") or "planned_values" not in data
            or not data.get("prior_state") or not data.get("configuration")):
        return frozenset()
    entries = [c for c in data.get("resource_changes") or [] if c.get("mode", "managed") == "managed"]
    if len(entries) > MAX_RESOURCES:
        return frozenset()
    nodes = [_Node(entry) for entry in entries]
    changed = [node for node in nodes if node.changed]
    if not changed or any(map(_opens_a_range, changed)):
        return frozenset()
    listed = {node.address for node in nodes}
    prior = ((data["prior_state"].get("values") or {}).get("root_module")) or {}
    if not set(_managed(prior)) <= listed:
        return frozenset()   # a resource whose plan is not shown

    # What selects by tag can reach whatever gets another tag.
    retagged = any(node.tags[0] != node.tags[1] for node in changed)
    start = [node for node in nodes if node.changed or retagged and node.reads_tags]
    reached = _reach(nodes, start, _Configuration((data["configuration"].get("root_module")) or {}, nodes))
    kept = {node.type for node in nodes if node.address in reached or not node.names}
    alone = {node.address for node in nodes if node.address not in reached and node.names and not node.changed}
    return frozenset(alone | {node.type for node in nodes} - kept)


def _managed(module: Mapping[str, Any]) -> Iterator[str]:
    for resource in module.get("resources") or []:
        if resource.get("mode", "managed") == "managed":
            yield str(resource.get("address"))
    for child in module.get("child_modules") or []:
        yield from _managed(child)


def _reach(nodes: list[_Node], start: list[_Node], configuration: _Configuration) -> set[str]:
    """Addresses of everything that is linked to one of these, in either direction."""
    known = {node.address: node for node in nodes}
    named: dict[str, set[str]] = {}
    mentioned: dict[str, set[str]] = {}
    for node in nodes:
        for name in node.names:
            named.setdefault(name, set()).add(node.address)
    shared = named.keys() | {name for node in nodes for name in node.outside}
    for node in nodes:
        for piece in node.pieces & shared:
            mentioned.setdefault(piece, set()).add(node.address)
    for node in nodes:   # what the project holds itself is compared as such
        node.foreign = {(text, service, arn) for text, service, arn in node.foreign if text not in named and (
            service == "kms" or not any(text[:m.start()] in named for m in re.finditer("[:/]", text)))}
    # An encryption key has an ID, an ARN and aliases, and the plan does not say which belong together.
    if any(service == "kms" for node in start if node.changed for _, service, _ in node.foreign):
        raise _Doubt
    granting = [node for node in nodes if node.grants]
    matching = [node for node in nodes if node.patterns]
    links: dict[str, set[str]] = {}
    for node in start:
        for target in configuration.references(node):
            links.setdefault(node.address, set()).add(target)
            links.setdefault(target, set()).add(node.address)

    def neighbours(node: _Node) -> Iterator[str]:
        yield from links.get(node.address, ())
        for name in node.names:
            yield from mentioned.get(name, ())
        for piece in node.pieces:
            yield from named.get(piece, ())
            if piece not in named:
                yield from mentioned.get(piece, ())
        for other in granting:
            if any(_covers(grant, node) for grant in other.grants):
                yield other.address
        for other in matching:
            if any(_fits(pattern, node) for pattern in other.patterns):
                yield other.address
        if node.patterns:
            yield from (other.address for other in nodes if any(_fits(pattern, other) for pattern in node.patterns))
        if node.grants:
            yield from (other.address for other in nodes if any(_covers(grant, other) for grant in node.grants))

    def walk(first: list[_Node], through_hubs: bool) -> set[str]:
        seen = {node.address for node in first}
        pending = list(first)
        while pending:
            node = pending.pop()
            if node.type in _HUBS and not node.changed and not through_hubs:
                continue
            for address in neighbours(node):
                if address not in seen:
                    seen.add(address)
                    pending.append(known[address])
        return seen

    network = [node for node in start if node.changed and _NETWORK.match(node.type)]
    return walk(start, False) | (walk(network, True) if network else set())

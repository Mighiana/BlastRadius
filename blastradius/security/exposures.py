"""Named exposures that are dangerous without a complete attack path.

The graph answers "what can the internet reach through these relationships?".
Some changes are worth naming on their own: a database given a public address, a
function URL without sign-in, an administrator policy, or SSH opened by a
standalone security-group rule. These checks look at one resource at a time, so
they also work for resources whose surroundings are outside the model.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field, replace
from typing import Container, Iterable, List, Mapping, Optional

from blastradius.brand import NAME
from blastradius.parser.blocks import Block, value_digest
from blastradius.parser.coverage import DATABASE_ENGINE_PORTS, DATABASE_TYPES
from blastradius.parser.ingress_rules import linked_groups, standalone_ingress
from blastradius.parser.models import ParsedConfig, Risk, TerraformResource
from blastradius.parser.values import (
    as_list, broad_public_ranges, named_resource, parse_policy_document, policy_statements, references)
from blastradius.security import permissions, resource_policy, rules
from blastradius.security.resource_policy import Audience, Grant
from blastradius.security.rules import aws_pattern_matches

PUBLIC_DATABASE = "public_database"
PUBLIC_FUNCTION = "public_function"
PUBLIC_API_ROUTE = "public_api_route"
API_ROUTE = "aws_apigatewayv2_route"
ADMIN_PERMISSIONS = "admin_permissions"
PUBLIC_SENSITIVE_PORT = "public_sensitive_port"
PUBLIC_ADMIN_PORT = "public_admin_port"
DATA_READ = "sensitive_data_read"
MARKER_REMOVED = "sensitive_marker_removed"
ALL_REMOVED = "all_resources_removed"
PROTECTED_REMOVED = "protected_resource_removed"
IDENTITY_PERMISSIONS = "identity_permissions"
RUNS_COMMAND = "runs_command"
BUCKET_GUARD_REMOVED = "bucket_guard_removed"
DENY_REMOVED = "deny_removed"
PROVIDER_TARGET_CHANGED = "provider_target_changed"
SERVER_TOKENS_OPTIONAL = "server_tokens_optional"
STARTUP_SCRIPT_CHANGED = "startup_script_changed"
BUCKET_ENCRYPTION_CHANGED = "bucket_encryption_changed"
WEAKER_PROTECTION = "weaker_protection"
PUBLIC_ROLE_TRUST = "public_role_trust"
EXTERNAL_ROLE_TRUST = "external_role_trust"
RESTRICTED_ROLE_TRUST = "restricted_role_trust"
# Findings that name other parties; a policy may list those parties as trusted.
PUBLIC_KMS_POLICY = "public_kms_policy"
PUBLIC_SECRET_POLICY = "public_secret_policy"
PUBLIC_SQS_POLICY = "public_sqs_policy"
PUBLIC_ECR_POLICY = "public_ecr_policy"
PUBLIC_SNS_POLICY = "public_sns_policy"
PUBLIC_S3_POLICY = "public_s3_policy"
PARTY_KINDS = (EXTERNAL_ROLE_TRUST, RESTRICTED_ROLE_TRUST) + tuple(
    f"{kind}_{service}_policy" for service, _, _, _ in resource_policy.POLICY_OWNERS.values()
    for kind in ("external", "restricted")
)

_DATABASE_PORTS = (1433, 1521, 3306, 5432, 5439)
# The ports of AWS Security Hub control EC2.19, "ports with high risk", without 22 and 3389, which have a finding of their own.
_HIGH_RISK_PORTS = (20, 21, 23, 25, 110, 135, 143, 445, 1433, 1434, 3000, 3306, 4333, 5000, 5432, 5500, 5601, 8080, 8088, 8888, 9200, 9300)
# Beside them: Docker, NetBIOS and NFS file shares, VNC and WinRM remote control, Redis, Memcached and MongoDB.
_SENSITIVE_PORTS = tuple(sorted({*_DATABASE_PORTS, *_HIGH_RISK_PORTS, 139, 2049, 2375, 2376, 5900, 5985, 5986, 6379, 11211, 27017}))
_POLICY_TYPES = ("aws_iam_policy", "aws_iam_role_policy", "aws_iam_user_policy", "aws_iam_group_policy")
_ATTACHMENT_TYPES = (
    "aws_iam_role_policy_attachment", "aws_iam_user_policy_attachment", "aws_iam_group_policy_attachment",
)
_ADMIN_POLICY_SUFFIX = ":aws:policy/AdministratorAccess"


@dataclass(frozen=True)
class ExposureFinding:
    """One dangerous setting, and the resource block that contains it."""

    kind: str
    title: str
    detail: str
    current: str
    fix: str
    severity: Risk
    resource: str
    # What was exposed. Differs from `resource` when a separate rule exposes a
    # group, so moving a rule between blocks is not mistaken for a new exposure.
    subject: str
    scope: str = ""
    # The attack graph already scores this exposure through an edge.
    in_graph: bool = False
    # Account or organization IDs the finding is about (role trust).
    parties: tuple[str, ...] = ()
    # Action patterns the finding covers; a later version that adds one is new.
    grants: tuple[str, ...] = ()
    # The understood statements behind the finding; empty when any part was not understood.
    allows: tuple[Grant, ...] = field(default=(), repr=False, compare=False)


def exposure_findings(config: ParsedConfig, covered: Optional[List[ExposureFinding]] = None) -> List[ExposureFinding]:
    """Every named exposure in one configuration, in a stable order."""
    groups = [r for r in _all(config) if r.type == "aws_security_group"]
    graph_groups = {r.address for r in config.of_type("aws_security_group")}
    effective = {r.address: r for r in with_standalone_ingress(groups, _all(config))}
    findings: List[ExposureFinding] = []
    database_ports: dict[str, set[int]] = {}
    sockets = {r.get("api_id") for r in _all(config) if r.type == API_ROUTE and r.get("route_key") == "$connect"} - {None}
    for resource in _all(config):
        if _disabled(resource):
            continue
        rule = standalone_ingress(resource)
        if rule is not None and _linked_group(resource, groups) is None:
            findings.extend(_port_findings(
                TerraformResource("aws_security_group", "", {"ingress": [rule]}, module_address=resource.address),
                False, covered=covered))
        elif resource.type in DATABASE_TYPES:
            findings.extend(_database_findings(resource, list(effective.values()), database_ports))
        elif resource.type == "aws_lambda_function_url":
            findings.extend(_function_url_findings(resource))
        elif resource.type in (API_ROUTE, "aws_api_gateway_method"):
            findings.extend(_api_route_findings(resource, sockets))
        else:
            findings.extend(_admin_permission_findings(resource))
    for group in effective.values():
        findings.extend(_port_findings(group, group.address in graph_groups, database_ports.get(group.address), covered))
    findings.extend(_role_trust_findings(config))
    findings.extend(_access_policy_findings(config))
    findings.extend(_identity_permission_findings(config, permissions.role_reach(
        config, lambda group: _is_open(effective.get(group.address, group)))))
    findings.extend(_command_finding(address, digest) for address, digest in config.commands.items())
    unique: dict[tuple[str, str, str], ExposureFinding] = {}
    for found in findings:
        key = (found.kind, found.subject, found.scope)
        same = unique.get(key)
        if same is None:
            unique[key] = found
        else:
            # Two statements for the same audience are one finding with the actions of both.
            kept = found if found.severity.rank > same.severity.rank else same
            allows = same.allows + found.allows if same.allows and found.allows else ()
            unique[key] = replace(kept, allows=allows,
                                  grants=tuple(sorted({*same.grants, *found.grants})))
    return sorted(unique.values(), key=lambda f: (-f.severity.rank, f.kind, f.subject, f.scope))


def _covers(have: str, grant: str) -> bool:
    """Whether the action pattern `have` allows everything `grant` allows. Unsure is no."""
    if have == grant:
        return True
    if "*" in grant or "?" in grant:
        # Two wildcard patterns: only a plain `prefix*` is compared.
        prefix = have[:-1]
        return have.endswith("*") and "*" not in prefix and "?" not in prefix and grant.startswith(prefix)
    return aws_pattern_matches(grant, have)


def _value_covers(op: str, have: str, value: str) -> bool:
    """Whether every request matching condition value `value` also matches `have`."""
    if have == value:
        return True
    if op == "stringequals":
        return False
    if op == "stringlike":
        return _covers(have, value)
    # ARN operators compare the six parts one by one, so a wildcard never spans two of them.
    old, new = have.split(":", 5), value.split(":", 5)
    return len(old) == len(new) and all(a == b or _covers(a, b) for a, b in zip(old, new))


def _includes(old: Grant, new: Grant) -> bool:
    """Whether `old` provably allowed everyone that `new` allows, on at least the same resources."""
    if "*" not in old.principals and not set(new.principals) <= set(old.principals):
        return False
    if bool(old.resources) != bool(new.resources) or any(
            not any(_covers(have, resource) for have in old.resources) for resource in new.resources):
        return False
    limits = {(op, key): values for op, key, values in new.conditions}
    for op, key, values in old.conditions:
        if (op, key) not in limits:
            return False
        if any(not any(_value_covers(op, have, value) for have in values) for value in limits[op, key]):
            return False
    return True


def new_findings(before: Iterable[ExposureFinding], after: Iterable[ExposureFinding]) -> List[ExposureFinding]:
    """Exposures that are absent from `before`, or were less severe there."""
    known = {(f.kind, f.subject, f.scope): f for f in before}

    # Compare individual ports even when a range was split or narrowed.
    ports: dict[str, set[str]] = {}
    for item in known.values():
        if item.kind == PUBLIC_SENSITIVE_PORT:
            ports.setdefault(item.subject, set()).update(item.grants)

    def added(finding: ExposureFinding) -> bool:
        if finding.kind == PUBLIC_SENSITIVE_PORT:
            return not set(finding.grants) <= ports.get(finding.subject, set())
        old = known.get((finding.kind, finding.subject, finding.scope))
        if finding.kind == PUBLIC_DATABASE and old:
            opened = finding.severity is Risk.CRITICAL and old.severity is not Risk.CRITICAL
            return opened or rules.opens_more(old.grants, finding.grants)
        if finding.allows:
            # Going from everyone to one account is not new access. Only a full match counts.
            # What a role may do and who may use it are separate questions about one subject.
            identity = finding.kind == IDENTITY_PERMISSIONS
            previous = [f for f in known.values() if f.subject == finding.subject
                        and (f.kind == IDENTITY_PERMISSIONS) == identity]
            if previous and all(f.allows for f in previous):
                for grant in finding.allows:
                    actions = [a for f in previous for have in f.allows if _includes(have, grant)
                               for a in have.actions]
                    if any(not any(_covers(a, action) for a in actions) for action in grant.actions):
                        return True
                return False
        had = [g.lower() for g in old.grants] if old else []
        if finding.kind.startswith(("public_", "open_")) and finding.kind.endswith("_policy"):
            # What an unconditional grant to everyone already allowed on the same key or topic adds nothing.
            had += [g.lower() for f in known.values() if f.subject == finding.subject and f.kind.endswith("_policy")
                    and f.scope.rpartition(" ")[2] == resource_policy.ANYONE
                    and f.scope.rpartition(" ")[0] == finding.scope.rpartition(" ")[0] for g in f.grants]
            if old is None and finding.grants and all(
                    any(_covers(have, grant.lower()) for have in had) for grant in finding.grants):
                return False
        return old is None or old.severity.rank < finding.severity.rank or any(
            not any(_covers(have, grant.lower()) for have in had) for grant in finding.grants)
    return [f for f in after if added(f)]


def with_new_names(findings: Iterable[ExposureFinding], renamed: Mapping[str, str]) -> List[ExposureFinding]:
    """The baseline findings under the addresses that `moved` blocks give their resources."""
    if not renamed:
        return list(findings)
    old = re.compile(r"(?<![\w.-])(" + "|".join(
        re.escape(a) for a in sorted(renamed, key=len, reverse=True)) + r")(?![\w-])")

    def now(text: str) -> str:
        return old.sub(lambda match: renamed[match[1]], text)

    return [replace(f, subject=now(f.subject), resource=now(f.resource), scope=now(f.scope),
                    allows=tuple(replace(g, resources=tuple(map(now, g.resources))) for g in f.allows))
            for f in findings]


def _is_open(group: TerraformResource) -> bool:
    return bool(rules.public_ingress_findings(group))


def permission_notes(config: ParsedConfig) -> list:
    """Permissions that were left out because only private servers use the role."""
    groups = {r.address: r for r in with_standalone_ingress(
        [r for r in _all(config) if r.type == "aws_security_group"], _all(config))}
    return permissions.private_role_notes(
        config, permissions.role_reach(config, lambda group: _is_open(groups.get(group.address, group))))


_LOCAL = re.compile(r"(?:\$\{\s*)?local\.([A-Za-z_][\w-]*)(?:\s*\})?")
GUARD_FLAGS = ("block_public_acls", "ignore_public_acls", "block_public_policy", "restrict_public_buckets")


def _bucket_of(value: object, config: ParsedConfig) -> str:
    """The one bucket in the configuration that a `bucket` setting names, or an empty string."""
    value = _behind_locals(value, config)
    named = [named_resource(value)]
    if not named[0] and isinstance(value, str):
        named = [r.module_address or r.address for r in _all(config)
                 if r.type == "aws_s3_bucket" and value and r.get("bucket") == value]
    return named[0] if len(named) == 1 else ""


def _behind_locals(value: object, config: ParsedConfig) -> object:
    """What a plain `local.name` stands for. Any other expression is returned as it is."""
    for _ in range(10):
        match = _LOCAL.fullmatch(value.strip()) if isinstance(value, str) else None
        block = (config.blocks or {}).get(f"local.{match[1]}") if match else None
        if block is None or block.duplicate or not isinstance(block.body, str):
            break
        text = block.body
        value = text[1:-1] if len(text) > 1 and text[0] == text[-1] == '"' else text
    return value


def _setting_target(setting: TerraformResource, config: ParsedConfig) -> str:
    """What a bucket setting belongs to: a bucket here, the name of one elsewhere, or an expression with its digest."""
    bucket = _behind_locals(setting.get("bucket"), config)
    named = _bucket_of(bucket, config)
    if not named and isinstance(bucket, str) and re.fullmatch(r"[a-z0-9.-]{3,63}", bucket):
        named = f"S3 bucket {bucket}"
    if named or not bucket:
        return named or setting.module_address or setting.address
    # Another expression can name another bucket, so it is another target.
    return f"The bucket of {setting.module_address or setting.address} ({value_digest(bucket, config.blocks or {})[:8]})"


def bucket_guards(config: ParsedConfig) -> dict[str, list[str]]:
    """{bucket: public access block settings that are on}."""
    found: dict[str, set[str]] = {}
    for block in _all(config):
        if block.type == "aws_s3_bucket_public_access_block" and not _disabled(block):
            found.setdefault(_setting_target(block, config), set()).update(
                f for f in GUARD_FLAGS if block.get(f) is True)
    return {bucket: sorted(flags) for bucket, flags in found.items()}


_ALGORITHMS = ("aes256", "aws:kms", "aws:kms:dsse")
_ENCRYPTION = "aws_s3_bucket_server_side_encryption_configuration"
_OTHER_KEY = "other key "
_UNREAD = "unread "


def bucket_encryption(config: ParsedConfig) -> dict[str, tuple[str, str]]:
    """{bucket: (algorithm, key)}. The key is an address in this configuration, or a digest of any other key.

    An algorithm that is not a literal is a digest too, with everything that it depends on.
    """
    keys = {str(r.get(name)): r.module_address or r.address for r in _all(config) if r.type == "aws_kms_key"
            for name in ("arn", "id", "key_id") if r.get(name)}
    own = set(keys.values()) | {r.module_address or r.address for r in _all(config) if r.type == "aws_kms_key"}

    def digest(value: object) -> str:
        return value_digest(value, config.blocks or {})

    def own_key(key: object) -> str:
        key = _behind_locals(key, config)
        named = named_resource(key)
        if named.startswith("aws_kms_alias."):
            if not str(key).rstrip(" }").endswith(".arn"):
                return ""   # AWS looks up a plain alias name in the account of whoever uploads
            alias = (config.blocks or {}).get(named)
            named = named_resource(_behind_locals(
                alias.body.get("target_key_id"), config)) if alias and isinstance(alias.body, dict) else ""
        if named in own or named.split("[")[0] in own:
            return named
        return str(key) if key in own else keys.get(str(key), "")

    found = {}
    for setting in _all(config):
        if setting.type != _ENCRYPTION or _disabled(setting):
            continue
        used = [d for rule in as_list(setting.get("rule")) if isinstance(rule, dict)
                for d in as_list(rule.get("apply_server_side_encryption_by_default")) if isinstance(d, dict)]
        algorithm = ""
        if used or setting.get("dynamic") or any(
                isinstance(rule, dict) and rule.get("dynamic") for rule in as_list(setting.get("rule"))):
            plain = str(_behind_locals(used[0].get("sse_algorithm"), config) or "").strip().lower() if len(used) == 1 else ""
            algorithm = plain if plain in _ALGORITHMS else _UNREAD + digest(setting.attributes)
        key = used[0].get("kms_master_key_id") if used else None
        text = (own_key(key) or _OTHER_KEY + digest(key)) if key else ""
        found[_setting_target(setting, config)] = (algorithm, text)
    return found


def encryption_finding(bucket: str, old: Optional[tuple[str, str]],
                       new: Optional[tuple[str, str]]) -> Optional[ExposureFinding]:
    """Adding encryption is harmless. Losing a KMS key, or depending on an unknown one, is not."""
    algorithm, key = new or ("", "")
    had_key = old is not None and old[0].startswith("aws:kms")
    if new == old:
        return None
    if algorithm.startswith(_UNREAD):
        title, detail = "uses an encryption setting that could not be read", "The algorithm is not a known literal value."
    elif had_key and not algorithm.startswith("aws:kms"):
        title = "is no longer encrypted with a KMS key"
        detail = "New objects get the default encryption of S3. Permissions of the key no longer protect them."
    elif key.startswith(_OTHER_KEY):
        title = "is encrypted with a key that could not be found in this configuration"
        detail = "Whoever controls that key can stop access to new objects."
    elif had_key and old is not None and key != old[1]:
        title, detail = "is encrypted with another key", "The permissions of the new key decide who can read new objects."
    else:
        return None
    return ExposureFinding(
        kind=BUCKET_ENCRYPTION_CHANGED, title=f"{bucket} {title}", detail=detail,
        current=f"Algorithm: {'not a known value' if algorithm.startswith(_UNREAD) else algorithm or 'not set'}",
        fix="Confirm that this change of the encryption is intended.",
        severity=Risk.MEDIUM, resource=bucket, subject=bucket)


_DENY_TARGETS = ("role", "user", "group", "bucket", "queue_url", "secret_arn", "repository", "key_id", "arn")


def deny_statements(config: ParsedConfig) -> dict[str, list[str]]:
    """{what a policy belongs to: its deny statements}, without their names."""
    found: dict[str, set[str]] = {}
    for policy in _all(config):
        if _disabled(policy) or not policy.get("policy"):
            continue
        document, _ = resource_policy.resolve_policy(policy.get("policy"), config)
        denies = {json.dumps({k: v for k, v in s.items() if k != "Sid"}, sort_keys=True, default=str)
                  for s in as_list((document or {}).get("Statement")) if isinstance(s, dict) and s.get("Effect") == "Deny"}
        if not denies:
            continue
        separate = policy.type.endswith("_policy") and policy.type != "aws_iam_policy"
        targets = [ref for name in _DENY_TARGETS for ref in references(policy.get(name))] if separate else []
        for target in targets or [policy.address]:
            found.setdefault(target, set()).update(denies)
    return {target: sorted(denies) for target, denies in found.items()}


def guard_removed_finding(bucket: str, flags: Iterable[str], sensitive: bool) -> ExposureFinding:
    """A bucket loses settings that keep it private whatever its policy or ACL says."""
    names = ", ".join(sorted(flags))
    return ExposureFinding(
        kind=BUCKET_GUARD_REMOVED,
        title=f"{bucket} loses its protection against public access",
        detail=(f"These public access block settings are no longer on: {names}. A later policy or ACL could then make "
                "the bucket public."),
        current=f"Not set: {names}",
        fix="Keep the aws_s3_bucket_public_access_block for this bucket, with all four settings true.",
        severity=Risk.HIGH if sensitive else Risk.MEDIUM, resource=bucket, subject=bucket, scope=names,
    )


# Settings of the AWS provider that decide which account Terraform changes, and as whom.
_PROVIDER_TARGET = ("assume_role", "assume_role_with_web_identity", "profile", "access_key", "secret_key", "token",
                    "shared_credentials_files", "shared_config_files", "allowed_account_ids",
                    "forbidden_account_ids", "endpoints")


def provider_targets(blocks: Optional[Mapping[str, Block]]) -> dict[str, str]:
    """{AWS provider block: digest of its account settings}. Values can be secrets, so they are never kept."""
    found = {}
    for address, block in (blocks or {}).items():
        if block.kind == "provider" and address.startswith("provider.aws"):
            body = block.body if isinstance(block.body, dict) else {"duplicate": block.fingerprint}
            kept = {k: v for k, v in body.items() if k in _PROVIDER_TARGET or k == "duplicate"}
            found[address] = value_digest(kept, blocks or {}) if kept else ""
    return found


def provider_changed_finding(address: str) -> ExposureFinding:
    return ExposureFinding(
        kind=PROVIDER_TARGET_CHANGED,
        title=f"{address} uses a different account, role or login",
        detail="Terraform would make its changes with other credentials, perhaps in another AWS account.",
        current="Account settings of the AWS provider differ from the baseline",
        fix="Confirm which account and role this configuration should use.",
        severity=Risk.HIGH, resource=address, subject=address,
    )


def provider_region_changed_finding(address: str) -> ExposureFinding:
    return ExposureFinding(
        kind=PROVIDER_TARGET_CHANGED,
        title=f"{address} uses a different AWS region",
        detail="Terraform would create resources again in the new region and lose sight of the old ones.",
        current="AWS region differs from the baseline",
        fix="Revert the region change, or run terraform plan and migrate existing data before applying.",
        severity=Risk.HIGH, resource=address, subject=address,
    )


def _tokens(server: Mapping) -> str:
    options = [o for o in as_list(server.get("metadata_options")) if isinstance(o, dict) and o.get("http_tokens")]
    return str(options[0]["http_tokens"]).strip().lower() if options else ""


def server_findings(address: str, old: Mapping, new: Mapping, scripts: bool) -> List[ExposureFinding]:
    """What a change weakens on a server that exists on both sides. `scripts`: the input shows whole scripts."""
    findings = []
    # A plan can leave the setting out because it is not known yet, so only files show that it was removed.
    if _tokens(old) == "required" and _tokens(new) != "required" and (_tokens(new) or scripts):
        findings.append(ExposureFinding(
            kind=SERVER_TOKENS_OPTIONAL,
            title=f"{address} no longer protects its login keys with session tokens",
            detail=("Without required tokens (IMDSv2), a flaw in an application on this server can be enough to read "
                    "the keys of its role."),
            current=f'http_tokens = "{_shown(_tokens(new))}"' if _tokens(new) else "http_tokens is no longer set", fix='Keep http_tokens = "required".',
            severity=Risk.HIGH, resource=address, subject=address))
    names = ("user_data", "user_data_base64")
    if scripts and any(new.get(n) and new.get(n) != old.get(n) for n in names):
        findings.append(ExposureFinding(
            kind=STARTUP_SCRIPT_CHANGED,
            title=f"{address} has a different startup script",
            detail=f"The server runs this script with full rights when it starts. {NAME} does not read scripts.",
            current="user_data differs from the baseline",
            fix="Read the script, and confirm that it does only what it should.",
            severity=Risk.MEDIUM, resource=address, subject=address))
    return findings


def file_names(names: List[str]) -> str:
    """File names come from the change under review: no control characters, bounded, at most three."""
    shown = ["".join(c if c.isprintable() else "?" for c in name)[:120] for name in names[:3]]
    return ", ".join(shown) + (f" and {len(names) - 3} more" if len(names) > 3 else "")


def _what_changed(files: List[str], values: List[str]) -> str:
    parts = ([f"the file {file_names(files)}"] if files else []) + ([f"the value {file_names(values)}"] if values else [])
    return " and ".join(parts)


_NOT_FOLLOWED = "Files that the script calls in turn are not followed."


_CAN_USE = "The code does not write out which files it reads, so {what} can be one of them."


def script_file_finding(address: str, files: List[str], values: List[str] = [], possible: List[str] = []) -> ExposureFinding:
    """The text of a server's start script is the same, but a file or a value that it is made of changed.

    `possible` holds changed files that it can be made of: which ones it reads is not written out.
    """
    if possible and not files and not values:
        what = _what_changed(possible, [])
        return ExposureFinding(
            kind=STARTUP_SCRIPT_CHANGED,
            title=f"{address} can have a different startup script: {what} changed",
            detail=(f"The server runs its startup script with full rights when it starts. {_CAN_USE.format(what=what)} "
                    f"{NAME} does not read scripts. {_NOT_FOLLOWED}"),
            current=f"{what} differs from the baseline",
            fix="Check whether the startup script is made from the changed file. If it is, confirm that the script does only what it should.",
            severity=Risk.MEDIUM, resource=address, subject=address, scope="file")
    what = _what_changed(files, values)
    return ExposureFinding(
        kind=STARTUP_SCRIPT_CHANGED,
        title=f"{address} has a different startup script: {what} changed",
        detail=(f"The server runs its startup script with full rights when it starts, and that script is made from {what}. "
                f"{NAME} does not read scripts. {_NOT_FOLLOWED}"),
        current=f"{what} differs from the baseline",
        fix="Read the changed file or value, and confirm that the script does only what it should.",
        severity=Risk.MEDIUM, resource=address, subject=address, scope="file")


def command_file_finding(address: str, files: List[str], values: List[str] = [], possible: List[str] = []) -> ExposureFinding:
    """A command that Terraform runs is written the same, but a file or a value that it uses, or can use, changed."""
    if possible and not files and not values:
        what = _what_changed(possible, [])
        return ExposureFinding(
            kind=RUNS_COMMAND,
            title=f"{address} runs a command that can use a changed file: {file_names(possible)}",
            detail=(f"Terraform runs it with the permissions of whoever applies the change. {_CAN_USE.format(what=what)} "
                    f"{NAME} does not read or run commands or scripts. {_NOT_FOLLOWED}"),
            current=f"{what} differs from the baseline",
            fix="Check whether the command uses the changed file. If it does, confirm that it does only what it should.",
            severity=Risk.HIGH, resource=address, subject=address, scope="file")
    parts = ([f"a changed file: {file_names(files)}"] if files else []) + (
        [f"a changed value: {file_names(values)}"] if values else [])
    return ExposureFinding(
        kind=RUNS_COMMAND,
        title=f"{address} runs a command that uses " + ", and ".join(parts),
        detail=(f"Terraform runs it with the permissions of whoever applies the change. {NAME} does not read or "
                f"run commands or scripts, so what the change does is not checked. {_NOT_FOLLOWED}"),
        current=f"{_what_changed(files, values)} differs from the baseline",
        fix="Read the changed file or value, and confirm that the command does only what it should.",
        severity=Risk.HIGH, resource=address, subject=address, scope="file")


def deny_removed_finding(address: str) -> ExposureFinding:
    """A rule that refused access is gone or different, which can only widen access."""
    return ExposureFinding(
        kind=DENY_REMOVED,
        title=f"A deny rule for {address} was removed or changed",
        detail="A deny rule refuses access whatever other policies allow. Without it, access may be wider than before.",
        current="The earlier deny statement is not present",
        fix="Restore the deny statement, or confirm that what it refused is now meant to be allowed.",
        severity=Risk.MEDIUM, resource=address, subject=address,
    )


def _command_finding(address: str, digest: str) -> ExposureFinding:
    return ExposureFinding(
        kind=RUNS_COMMAND,
        title=f"{address} runs a command or program during Terraform",
        detail=(f"Terraform runs it with the permissions of whoever applies the change. {NAME} does not read or "
                "run commands, so what it does is not checked."),
        current="A provisioner or an external program",
        fix="Read the command, and confirm that it is needed and does only what it should.",
        severity=Risk.HIGH, resource=address, subject=address, scope=digest,
    )


def _identity_permission_findings(config: ParsedConfig, reach: dict[str, bool]) -> List[ExposureFinding]:
    """Permissions that the attack graph does not follow."""
    findings = []
    for who, policies in permissions.holders(config).items():
        for policy, granted in permissions.grants(policies, config).items():
            if reach.get(who) is False:   # only private servers use it: ordinary permissions are a note
                granted = [replace(g, actions=permissions.matters_everywhere(g, config)) for g in granted]
                granted = [g for g in granted if g.actions]
            if not granted:
                continue
            actions = sorted({a for g in granted for a in g.actions})
            spelled = permissions.spelling(policies)
            shown = _shown(", ".join(spelled.get(a, a) for a in actions[:4]) + (f" and {len(actions) - 4} more" if len(actions) > 4 else ""))
            power = any(map(permissions.powerful, actions))
            user = "A server that is open to the internet uses this role. " if reach.get(who) else ""
            findings.append(ExposureFinding(
                kind=IDENTITY_PERMISSIONS,
                title=f"{who} is allowed to use {shown}",
                detail=user + ("With these permissions it can give itself or others more access." if power else
                               f"{NAME} does not follow what these permissions reach, so check them by hand."),
                current=f"Allow {shown}",
                fix="List only the actions and resources that are really needed.",
                severity=Risk.HIGH if power or user else Risk.MEDIUM,
                resource=policy, subject=who, scope=policy, allows=tuple(granted), grants=tuple(actions),
            ))
    return findings


def data_read_findings(before: Mapping[tuple[str, str], list], after: Mapping[tuple[str, str], list], renamed: Mapping[str, str],
                       stayed: Container[str]) -> List[ExposureFinding]:
    """Who may newly read a sensitive bucket that was there before, or more of it."""
    old: dict[tuple[str, str], list] = {}
    for (who, bucket), grants in before.items():
        old.setdefault((renamed.get(who, who), renamed.get(bucket, bucket)), []).extend(grants)
    findings = []
    for (who, bucket), grants in sorted(after.items()):
        had = old.get((who, bucket), [])
        if bucket not in stayed or all(
                any(action in have.actions and _includes(have, replace(grant, resources=(objects,))) for have in had)
                for grant in grants for objects in grant.resources for action in grant.actions):
            continue
        findings.append(ExposureFinding(
            kind=DATA_READ,
            title=f"{who} may read {'more of ' if had else ''}{bucket}, which is marked as sensitive",
            detail="The change gives this access to whoever can use it.",
            current=f"Read {_shown(', '.join(sorted({o for g in grants for o in g.resources})))}",
            fix="Allow only the folders that are really needed, or confirm that the access is intended.",
            severity=Risk.MEDIUM, resource=who, subject=who, scope=bucket))
    return findings


def marker_removed_finding(bucket: str) -> ExposureFinding:
    """The change itself stopped marking a bucket sensitive, which hides paths to it."""
    return ExposureFinding(
        kind=MARKER_REMOVED,
        title=f"{bucket} is no longer marked as sensitive",
        detail="Its sensitive tag was removed or changed, so paths to it no longer count as critical.",
        current="No recognized sensitive tag",
        fix="Restore the tag, or confirm that the bucket no longer holds sensitive data.",
        severity=Risk.HIGH, resource=bucket, subject=bucket,
    )


def all_removed_finding(count: int) -> ExposureFinding:
    """Every managed resource is gone; an empty result is not evidence of safety."""
    return ExposureFinding(
        kind=ALL_REMOVED,
        title="All Terraform resources were removed",
        detail=(f"The baseline has {count} managed resource{'' if count == 1 else 's'} or module calls and "
                "the change has none, so there is nothing left to analyze."),
        current="No managed resources",
        fix="Confirm that deleting or abandoning every resource is intended, and that the right directory was analyzed.",
        severity=Risk.HIGH, resource="", subject="*",
    )


def protected_removed_finding(address: str, what: str, instance_title: str = "") -> ExposureFinding:
    """A data-holding resource or one of its instances disappears."""
    return ExposureFinding(
        kind=PROTECTED_REMOVED,
        title=instance_title or f"{address} was removed",
        detail=(f"The {what} block remains, but Terraform may destroy the listed copies. Check the plan."
                if instance_title else f"This {what} is no longer in the configuration. Terraform will destroy it, or stop managing it "
                "if a `removed` block keeps it."),
        current="Not present after the change",
        fix="Confirm the removal is intended, or add a `moved` block if the resource was renamed.",
        severity=Risk.HIGH, resource=address, subject=address,
    )


def _shown(text: str) -> str:
    """Condition values come from the change under review: show plain characters only, bounded."""
    plain = re.sub(r"[^A-Za-z0-9 ,:/.*?-]", "?", text)
    return plain if len(plain) <= 160 else plain[:157] + "..."


def _role_trust_findings(config: ParsedConfig) -> List[ExposureFinding]:
    """Roles that anyone, another account, or a conditioned public audience may assume."""
    findings = []
    for trust in resource_policy.role_trusts(config):
        address = trust.address
        for statement in trust.statements:
            allows = (statement.grant,) if statement.grant and not trust.deny else ()
            github = "GitHub Actions" in statement.principals
            if statement.audience is Audience.PUBLIC:
                who = ("any GitHub Actions workflow in any repository" if github
                       else "anyone with AWS credentials")
                findings.append(ExposureFinding(
                    kind=PUBLIC_ROLE_TRUST,
                    title=f"{address} can be assumed by {who}",
                    detail=(f"The trust policy lets {who} use this role and everything it is allowed to do. "
                            "No network access to your servers is needed."),
                    current=('Federated GitHub provider without a ":sub" condition that names an owner' if github
                             else '"Principal": "*" without a recognized narrowing condition'),
                    fix=("Add a StringLike condition on token.actions.githubusercontent.com:sub for your "
                         "organization or repository." if github
                         else "Name the accounts, roles or services that need this role instead of \"*\"."),
                    severity=Risk.CRITICAL, resource=address, subject=address, allows=allows, scope=statement.detail,
                ))
            elif statement.audience is Audience.EXTERNAL:
                for account in statement.parties:
                    findings.append(ExposureFinding(
                        kind=EXTERNAL_ROLE_TRUST,
                        title=f"{address} can be assumed from AWS account {account}",
                        detail=("The trust policy names an account that is not known to be yours. Identities in "
                                "that account can use this role if their own account allows it."),
                        current=f"Principal in account {account}",
                        fix=("Confirm the account is intended. If it is yours or a trusted partner, list it under "
                             "trust.own_accounts or trust.trusted_accounts in blastradius.yml."),
                        severity=Risk.HIGH, resource=address, subject=address, scope=f"{account}:{statement.detail}",
                        parties=(account, *statement.others), allows=allows,
                    ))
            elif statement.audience is Audience.RESTRICTED:
                parties = statement.parties
                limit = _shown(", ".join(parties))
                findings.append(ExposureFinding(
                    kind=RESTRICTED_ROLE_TRUST,
                    title=f"{address} can be assumed by any identity that meets a condition ({limit})",
                    detail=("The trust policy is open to everyone and relies on a condition to narrow it. "
                            "Everything inside that organization, account or repository owner can use the role."),
                    current=f"Open principal limited by a condition: {limit}",
                    fix=("Confirm the condition is as narrow as intended. Trusted accounts and organizations can "
                         "be listed under trust in blastradius.yml."),
                    severity=Risk.MEDIUM, resource=address, subject=address, allows=allows,
                    scope=",".join([*parties, statement.detail]), parties=(*parties, *statement.others),
                ))
    return findings


_POLICY_WORDS = {
    "secret": ("Secrets Manager secret", "read or change the secret or its policy",
               "Limit access to the roles and services that need the secret."),
    "sqs": ("SQS queue", "send, receive or delete messages or change the queue",
            "Limit access to the producers and consumers of the queue."),
    "ecr": ("ECR repository", "pull, push or delete images or change repository access",
            "Limit access to the roles that publish or pull images."),
    "s3": ("S3 bucket", "read, write, list or delete objects or change the bucket's access",
           "Name the accounts, roles or services that use the bucket instead of \"*\"."),
    "kms": ("KMS key", "decrypt data, create grants or change the key policy",
            "Name the accounts, roles or services that use the key instead of \"*\"."),
    "sns": ("SNS topic", "publish to, subscribe to or reconfigure the topic",
            "Name the accounts or services that use the topic, or add an aws:SourceAccount or "
            "aws:PrincipalOrgID condition."),
}


def _bucket_policy(policy: resource_policy.AccessPolicy, config: ParsedConfig) -> resource_policy.AccessPolicy:
    """The statements that the attack graph and the public access block do not already settle."""
    carrier = policy.carrier.get("bucket")
    bucket = _bucket_of(carrier, config)
    guarded = any(
        r.type == "aws_s3_bucket_public_access_block" and not _disabled(r)
        and r.get("restrict_public_buckets") is True
        and (carrier == r.get("bucket") or bucket and bucket == _bucket_of(r.get("bucket"), config))
        for r in _all(config))

    def left(statements: tuple) -> tuple:
        return tuple(
            s for s in statements
            if s.audience not in (Audience.PUBLIC, Audience.RESTRICTED)
            or not (all(_reads_objects(a) for a in s.actions)
                    or guarded and s.audience is Audience.PUBLIC and s.detail == resource_policy.ANYONE))

    return replace(policy, statements=left(policy.statements), any_action=left(policy.any_action))


def _reads_objects(action: str) -> bool:
    return action.lower() in ("s3:getobject", "s3:getobjectversion")


def _access_policy_findings(config: ParsedConfig) -> List[ExposureFinding]:
    """Resource policies that let in anyone, another account, or a conditioned public audience."""
    findings = []
    sensitive = {r.module_address or r.address for r in _all(config)
                 if r.type == "aws_s3_bucket" and rules.is_sensitive_bucket(r)}
    for policy in resource_policy.access_policies(config):
        thing, can, fix = _POLICY_WORDS[policy.service]
        subject = policy.subject
        if policy.service == "s3":
            policy = _bucket_policy(policy, config)

        def finding(kind: str, title: str, detail: str, current: str, severity: Risk, how: str = fix,
                    scope: str = "", parties: tuple[str, ...] = (),
                    statements: Iterable = ()) -> ExposureFinding:
            statements = list(statements)
            grants = tuple(sorted({a for s in statements for a in s.actions}))
            allows = tuple(s.grant for s in statements if s.grant and s.grant.resources)
            if len(allows) != len(statements) or policy.deny or policy.both or not policy.linked or policy.unresolved:
                allows = ()
            if not scope:  # a public finding is identified by its principals and conditions too
                scope = ";".join(sorted({s.detail for s in statements}))
            return ExposureFinding(kind=f"{kind}_{policy.service}_policy", title=title, detail=detail,
                                   current=current, fix=how, severity=severity, resource=policy.address,
                                   subject=subject, scope=f"{policy.target} {scope}".strip(), parties=parties,
                                   grants=grants, allows=allows)

        # One finding per distinct set of principals and conditions: removing one grant leaves the others as they were.
        def by_detail(statements: Iterable) -> list[list]:
            groups: dict[str, list] = {}
            for s in statements:
                if s.audience is Audience.PUBLIC:
                    groups.setdefault(s.detail, []).append(s)
            return [groups[detail] for detail in sorted(groups)]

        # A bucket answers requests that are not signed; the other services need some AWS account.
        anyone = "anyone on the internet" if policy.service == "s3" else "anyone with AWS credentials"

        def did(group: list) -> str:
            return can if policy.service != "s3" else \
                "use " + _shown(", ".join(sorted({a for s in group for a in s.actions})))

        listed = by_detail(policy.statements)
        for group in listed:
            findings.append(finding(
                "public", f"{thing} {subject} can be used by {anyone}",
                f"The policy lets {anyone} {did(group)}.",
                '"Principal": "*" without a recognized narrowing condition',
                Risk.CRITICAL if policy.service in ("kms", "secret") or subject in sensitive else Risk.HIGH,
                statements=group))
        shown = {s.detail for group in listed for s in group}
        for group in by_detail(s for s in policy.any_action if s.detail not in shown):
            findings.append(finding(
                "open", f"{thing} {subject} allows some actions to {anyone}",
                "The policy is open to everyone for actions that do not read or change data by themselves. "
                "Confirm that this is intended.",
                '"Principal": "*" on low-impact actions', Risk.MEDIUM,
                statements=group))
        # Another account or a conditioned audience is reported for any action, listed or not.
        for statement in policy.any_action:
            allows = can if policy.service != "s3" and resource_policy.has_relevant_action(policy.service, statement.actions) else \
                "use the actions the statement lists (" + _shown(", ".join(statement.actions)) + ")"
            if statement.audience is Audience.EXTERNAL:
                for account in statement.parties:
                    findings.append(finding(
                        "external", f"{thing} {subject} can be used from AWS account {account}",
                        f"The policy names an account that is not known to be yours. It can {allows} if its own "
                        "account allows it.",
                        f"Principal in account {account}", Risk.HIGH,
                        "Confirm the account is intended. If it is yours or a trusted partner, list it under "
                        "trust.own_accounts or trust.trusted_accounts in blastradius.yml.",
                        scope=f"{account}:{statement.detail}", parties=(account, *statement.others),
                        statements=[statement]))
            elif statement.audience is Audience.RESTRICTED:
                limit = _shown(", ".join(statement.parties))
                findings.append(finding(
                    "restricted", f"{thing} {subject} can be used by any identity that meets a condition ({limit})",
                    f"The policy is open to everyone and relies on a condition to narrow it. Whoever meets it can "
                    f"{allows}.",
                    f"Open principal limited by a condition: {limit}", Risk.MEDIUM,
                    "Confirm the condition is as narrow as intended. Trusted accounts and organizations can be "
                    "listed under trust in blastradius.yml.",
                    scope=",".join([*statement.parties, statement.detail]),
                    parties=(*statement.parties, *statement.others), statements=[statement]))
    return findings


def _all(config: ParsedConfig) -> List[TerraformResource]:
    return [*config.resources, *config.exposure_resources]


def _disabled(resource: TerraformResource) -> bool:
    return resource.get("count") in (0, "0")


def _is_true(value: object) -> bool:
    return value is True or isinstance(value, str) and value.strip().lower() == "true"


# --- security groups -------------------------------------------------------

def with_standalone_ingress(
    groups: List[TerraformResource], resources: List[TerraformResource]
) -> List[TerraformResource]:
    """Copies of `groups` whose ingress also includes their standalone rules."""
    extra: dict[str, list] = {}
    for resource in resources:
        rule = standalone_ingress(resource)
        if rule is None or _disabled(resource):
            continue
        group = _linked_group(resource, groups)
        if group is not None:
            extra.setdefault(group.address, []).append(rule)
    return [
        replace(group, attributes={**group.attributes, "ingress": as_list(group.get("ingress")) + extra[group.address]})
        if group.address in extra else group
        for group in groups
    ]


def _linked_group(rule: TerraformResource, groups: List[TerraformResource]) -> Optional[TerraformResource]:
    linked = linked_groups(rule.get("security_group_id"), groups)
    return linked[0] if len(linked) == 1 else None


def _audience(ingress: rules.IngressFinding) -> str:
    return "the whole internet" if ingress.covers_everyone else "a very large part of the internet"


def _sensitive_ports(group: str, ingress: rules.IngressFinding, protocols: tuple[str, ...],
                     ports: set[int]) -> ExposureFinding:
    numbers = ", ".join(map(str, sorted(ports)))
    opened = f"Sensitive port {numbers} is" if len(ports) == 1 else f"Sensitive ports {numbers} are"
    source = ingress.source or group
    grants = tuple(f"{ingress.cidr} {protocol} {port}" for protocol in protocols for port in sorted(ports))
    return ExposureFinding(
        kind=PUBLIC_SENSITIVE_PORT, title=f"{opened} open to the internet on {source}",
        detail=f"The security group allows anyone on the internet to send traffic to {ingress.port_label}.",
        current=ingress.source_block, fix="Limit access to the networks or security groups that need it.",
        severity=Risk.HIGH, resource=source, subject=group, scope=",".join(grants), grants=grants)


def _port_findings(group: TerraformResource, in_graph: bool, database_ports: Optional[set[int]] = None,
                   covered: Optional[List[ExposureFinding]] = None) -> List[ExposureFinding]:
    findings = []
    for ingress in rules.public_ingress_findings(group):
        all_traffic = ingress.protocol in ("-1", "all")
        if not _disabled(group) and ingress.covers_everyone and (all_traffic or ingress.protocol in ("tcp", "6", "udp", "17")):
            ports = {p for p in _SENSITIVE_PORTS if all_traffic or ingress.from_port <= p <= ingress.to_port}
            tcp = ingress.protocol in ("tcp", "6")
            protocols = ("tcp", "udp") if all_traffic else ("tcp" if tcp else "udp",)
            visible = ports - (database_ports or set()) if tcp else ports
            if ingress.is_admin_port:
                visible = set()
            # When another finding covers a port, remember it for the next comparison.
            if covered is not None and ports - visible:
                covered.append(_sensitive_ports(group.address, ingress, protocols, ports - visible))
            if visible:
                findings.append(_sensitive_ports(group.address, ingress, protocols, visible))
        if not ingress.is_admin_port:
            continue
        opened = "Every port, including SSH and RDP," if all_traffic else (
            f"{rules.ADMIN_PORTS[rules.covered_admin_port(ingress.from_port, ingress.to_port)]} access")
        source = ingress.source or group.address
        findings.append(ExposureFinding(
            kind=PUBLIC_ADMIN_PORT,
            title=f"{opened} is open to {_audience(ingress)} on {source}",
            detail=(f"Anyone on the internet can try to log in ({ingress.cidr})." if ingress.covers_everyone
                    else f"Millions of unknown computers can try to log in ({ingress.cidr})."),
            current=ingress.source_block,
            fix="Allow only your office or VPN address range, or use SSM Session Manager.",
            severity=Risk.HIGH,
            resource=source,
            subject=group.address,
            scope=f"{ingress.cidr} {ingress.protocol} {ingress.from_port}-{ingress.to_port}",
            in_graph=in_graph,
        ))
    return findings


# --- databases -------------------------------------------------------------

def _database_findings(database: TerraformResource, groups: List[TerraformResource],
                       database_ports: dict[str, set[int]]) -> List[ExposureFinding]:
    if not _is_true(database.get("publicly_accessible")):
        return []
    ports = _database_ports(database)
    attached = linked_groups(database.get("vpc_security_group_ids"), groups)
    for group in attached:
        database_ports.setdefault(group.address, set()).update(ports)
    openings = [
        ingress for group in attached
        for ingress in rules.public_ingress_findings(group)
        if ingress.protocol in ("-1", "all") or ingress.protocol in ("tcp", "6")
        and any(ingress.from_port <= port <= ingress.to_port for port in ports)
    ]
    opened_by = max(openings, key=lambda ingress: ingress.covers_everyone, default=None)
    # Rules that are narrow on their own, also for different ports, can open it together.
    sources = sorted({cidr for group in attached for cidr in rules.sources_of(group, ports)})
    together = broad_public_ranges(sources)
    if opened_by is not None:
        title = f"Database {database.address} is open to {_audience(opened_by)}"
        detail = f"It has a public address and its security group allows {opened_by.cidr} on {opened_by.port_label}."
    elif together:
        title = f"Database {database.address} is open to a very large part of the internet"
        detail = f"It has a public address and its security group rules together allow {', '.join(together[:3])}."
    else:
        title = f"Database {database.address} is set to be publicly accessible"
        detail = "It has a public address. No open security group was found for it, so check who can connect."
    return [ExposureFinding(
        kind=PUBLIC_DATABASE, title=title, detail=detail,
        current="publicly_accessible = true",
        fix="Set publicly_accessible = false and connect through a private network or VPN.",
        severity=Risk.CRITICAL if opened_by is not None or together else Risk.HIGH,
        resource=database.address, subject=database.address,
        # Every range that reaches it, also a narrow one: together they show what a change opens further.
        grants=tuple(sources),
    )]


def _database_ports(database: TerraformResource) -> tuple[int, ...]:
    port = database.get("port")
    if isinstance(port, int) and not isinstance(port, bool):
        return (port,)
    if database.type == "aws_redshift_cluster":
        return (5439,)
    engine = str(database.get("engine") or "").lower()
    return next(((number,) for name, number in DATABASE_ENGINE_PORTS if name in engine), _DATABASE_PORTS)


# --- functions -------------------------------------------------------------

def _function_url_findings(url: TerraformResource) -> List[ExposureFinding]:
    if str(url.get("authorization_type") or "").upper() != "NONE":
        return []
    return [ExposureFinding(
        kind=PUBLIC_FUNCTION,
        title=f"Lambda URL {url.address} does not require sign-in",
        detail="AWS does not check who is calling, so the function must do its own sign-in checks.",
        current='authorization_type = "NONE"',
        fix='Use authorization_type = "AWS_IAM" unless this is meant to be a public endpoint.',
        severity=Risk.HIGH, resource=url.address, subject=url.address,
    )]


def _api_route_findings(route: TerraformResource, sockets: set[object]) -> List[ExposureFinding]:
    """A route of API Gateway that lets callers in without a check. The API itself is not modeled.

    `sockets` holds the WebSocket APIs: the ones with a `$connect` route.
    """
    if route.type == "aws_api_gateway_method":
        setting, method = "authorization", str(route.get("http_method") or "")
    else:
        setting, key = "authorization_type", str(route.get("route_key") or "")
        # A WebSocket checks callers when they connect; its other routes cannot have a check.
        if key != "$connect" and (route.get("api_id") in sockets or re.fullmatch(r"\$disconnect|[\w-]+", key)):
            return []
        method = key.split(" ")[0]
    # Browsers ask with OPTIONS, without sign-in, what a page may send. Without the setting there is no check.
    check = route.get(setting, "NONE")   # None: a plan that does not know it yet
    if method.upper() == "OPTIONS" or not isinstance(check, str) or check.upper() != "NONE":
        return []
    return [ExposureFinding(
        kind=PUBLIC_API_ROUTE,
        title=f"API route {route.address} does not require sign-in",
        detail="API Gateway does not check who is calling, so the program behind the route must do its own sign-in checks.",
        current=f'{setting} = "NONE"',
        fix=f'Set {setting} to an authorizer or "AWS_IAM" unless this is meant to be a public route.',
        severity=Risk.HIGH, resource=route.address, subject=route.address,
    )]


# --- administrator permissions ---------------------------------------------

def _admin_permission_findings(resource: TerraformResource) -> List[ExposureFinding]:
    current = ""
    if resource.type in _POLICY_TYPES:
        if any(_grants_everything(s.get("Effect"), s.get("Action"), s.get("Resource"))
               for s in policy_statements(parse_policy_document(resource.get("policy")))):
            current = '"Action": "*", "Resource": "*"'
    elif resource.type == "data.aws_iam_policy_document":
        if any(isinstance(s, dict) and not s.get("principals")
               and _grants_everything(s.get("effect", "Allow"), s.get("actions"), s.get("resources"))
               for s in as_list(resource.get("statement"))):
            current = 'actions = ["*"], resources = ["*"]'
    elif resource.type in _ATTACHMENT_TYPES:
        if str(resource.get("policy_arn") or "").endswith(_ADMIN_POLICY_SUFFIX):
            current = "policy_arn = AdministratorAccess"
    elif resource.type == "aws_iam_role":
        if any(str(arn).endswith(_ADMIN_POLICY_SUFFIX) for arn in as_list(resource.get("managed_policy_arns"))):
            current = "managed_policy_arns includes AdministratorAccess"
    if not current:
        return []
    return [ExposureFinding(
        kind=ADMIN_PERMISSIONS,
        title=f"{resource.address} gives full administrator access",
        detail="Whoever gets these permissions can read, change or delete everything in the AWS account.",
        current=current,
        fix="List only the actions and resources that are really needed.",
        severity=Risk.HIGH, resource=resource.address, subject=resource.address,
    )]


def _grants_everything(effect: object, actions: object, resources: object) -> bool:
    return (effect == "Allow" and any(a in ("*", "*:*") for a in as_list(actions))
            and "*" in as_list(resources))

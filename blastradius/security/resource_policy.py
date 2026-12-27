"""Who a resource policy lets in.

One evaluator for every policy that names its callers: IAM role trust first,
then resource access policies. It answers a single question per Allow
statement, "which audience may use these actions?", and fails closed: anything
it does not fully understand is UNKNOWN, never OWN.

Nothing here runs Terraform or calls AWS. Policy text is read with the bounded
reader in `blastradius.parser.values`.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections import Counter
from dataclasses import dataclass, field
from enum import Enum
from typing import Iterable, Optional

from blastradius.parser.models import Diagnostic, ParsedConfig, TerraformResource
from blastradius.parser.values import as_list, evaluate_policy_document, open_families, parse_policy_document, policy_statements
from blastradius.security.rules import aws_pattern_matches

TRUST_POLICY_UNRESOLVED = "TRUST_POLICY_UNRESOLVED"
TRUST_ACTIONS = ("sts:AssumeRole", "sts:AssumeRoleWithWebIdentity", "sts:AssumeRoleWithSAML", "sts:TagSession",
                 "sts:SetSourceIdentity")
# Stands for "the account Terraform runs in" (an unaliased aws_caller_identity).
OWN_ACCOUNT = "<own-account>"
CALLER_TYPE = "data.aws_caller_identity"
DOCUMENT_TYPE = "data.aws_iam_policy_document"


class Audience(str, Enum):
    NONE = "none"              # no relevant action is allowed
    OWN = "own"                # only the owner's account or an AWS service
    EXTERNAL = "external"      # a named account that is not known to be the owner's
    RESTRICTED = "restricted"  # everyone, narrowed by a recognized condition
    PUBLIC = "public"          # anyone
    UNKNOWN = "unknown"        # could not be decided


_ORDER = (Audience.NONE, Audience.OWN, Audience.RESTRICTED, Audience.EXTERNAL, Audience.UNKNOWN, Audience.PUBLIC)


def widest(audiences: Iterable[Audience]) -> Audience:
    """PUBLIC > UNKNOWN > EXTERNAL > RESTRICTED > OWN > NONE."""
    return max(audiences, key=_ORDER.index, default=Audience.NONE)


@dataclass(frozen=True)
class Grant:
    """Literal parts of one Allow, kept together for comparison only."""
    principals: tuple[str, ...]
    actions: tuple[str, ...]
    resources: tuple[str, ...]
    conditions: tuple[tuple[str, str, tuple[str, ...]], ...]


@dataclass(frozen=True)
class PolicyAudience:
    audience: Audience
    principals: tuple[str, ...]
    actions: tuple[str, ...]
    reason: str                # short and bounded; never raw policy text
    # Account and organization IDs that the statement names (EXTERNAL, RESTRICTED).
    parties: tuple[str, ...] = ()
    # A digest of the exact principals and condition values, so that a wider grant
    # to the same party is a different result. Never the values themselves.
    detail: str = ""
    # Parties behind the narrower principals of the same statement. Accepting the
    # statement means accepting these too.
    others: tuple[str, ...] = ()
    grant: Optional[Grant] = field(default=None, repr=False, compare=False)


_ACCOUNT = re.compile(r"\d{12}")
_ORGANIZATION = re.compile(r"o-[a-z0-9]{10,32}")
_PRINCIPAL_ARN = re.compile(
    r"arn:aws[a-z-]*:(?:iam|sts)::(?P<account>\d{12}|" + re.escape(OWN_ACCOUNT) + r"):"
    r"(?:root|(?:role|user|assumed-role|federated-user)/[\w+=,.@/-]+)")
_ANY_ARN = re.compile(r"arn:[^:]*:[^:]*:[^:]*:(?P<account>[^:]*):.*")
_LOCAL_PRINCIPAL = re.compile(r"\$\{(aws_iam_(?:role|user)\.[A-Za-z_][\w-]*)\.arn\}")
_NARROWING_OPERATORS = {"stringequals", "stringlike", "arnequals", "arnlike"}
_ACCOUNT_KEYS = {"aws:principalaccount", "aws:sourceaccount", "aws:sourceowner", "kms:calleraccount"}
_ARN_KEYS = {"aws:principalarn", "aws:sourcearn"}
_ORGANIZATION_KEYS = {"aws:principalorgid"}
_GITHUB = "token.actions.githubusercontent.com"
_GITHUB_OWNER = re.compile(r"repo:[A-Za-z0-9][A-Za-z0-9-]*/.+")


# A value taken from a policy is used only when it looks like what it should be: text
# such as `toset(["sts:AssumeRole"])` is an expression that was not evaluated, not an action.
_ACTION = re.compile(r"\*|[A-Za-z0-9-]+:[A-Za-z0-9*?]+")
_SERVICE = re.compile(r"[a-z0-9-]+(?:\.[a-z0-9-]+)*\.amazonaws\.com(?:\.cn)?")
_OPERATOR = re.compile(r"[A-Za-z]+(?::[A-Za-z]+)?")
_CONDITION_KEY = re.compile(r"[A-Za-z0-9:._-]+(?:/[A-Za-z0-9 _.:/=+@-]+)?")  # a tag key may hold spaces
_EXPRESSION = re.compile(r"[()\[\]{}]|\s\?|\?[\s\"]|(?<![\w.:/-])(?:var|local|module|data|each|count|self|path|terraform|aws_[a-z0-9_]+)\.")


def _computed(value: str) -> bool:
    """Whether a value read from a policy document block is an expression rather than a literal."""
    return bool(_EXPRESSION.search(_CALLER_TEMPLATE.sub("", value).replace(OWN_ACCOUNT, "")))


def _strings(value: object) -> Optional[list[str]]:
    """A non-empty list of non-empty strings, or None."""
    items = as_list(value)
    if not items or not all(isinstance(item, str) and item for item in items):
        return None
    return [str(item) for item in items]


def _is_own(account: str, own: frozenset[str]) -> bool:
    return account == OWN_ACCOUNT or account in own


def _aws_principal(text: str, own: frozenset[str], local: frozenset[str]) -> tuple[Audience, str]:
    """Audience of one `AWS` principal, and the account it names."""
    if text == "*":
        return Audience.PUBLIC, ""
    reference = _LOCAL_PRINCIPAL.fullmatch(text)
    if reference:
        return (Audience.OWN if reference[1] in local else Audience.UNKNOWN), ""
    arn = _PRINCIPAL_ARN.fullmatch(text)
    account = arn["account"] if arn else text if _ACCOUNT.fullmatch(text) or text == OWN_ACCOUNT else ""
    if not account:
        return Audience.UNKNOWN, ""
    return (Audience.OWN, "") if _is_own(account, own) else (Audience.EXTERNAL, account)


def _github(conditions: dict[tuple[str, str], list[str]]) -> Audience:
    """A GitHub Actions identity provider is open to every repository unless `:sub` names an owner."""
    subjects: list[str] = []
    for (operator, key), values in conditions.items():
        if operator not in ("stringequals", "stringlike") or not key.startswith(_GITHUB + ":"):
            return Audience.UNKNOWN
        if key == _GITHUB + ":sub":
            subjects.extend(values)
    if not subjects or any(value in ("*", "repo:*") for value in subjects):
        return Audience.PUBLIC
    if all(_GITHUB_OWNER.fullmatch(value) and "*" not in value.split("/")[0] and "?" not in value.split("/")[0]
           for value in subjects):
        return Audience.RESTRICTED
    return Audience.UNKNOWN


def _conditions(raw: object) -> Optional[dict[tuple[str, str], list[str]]]:
    """{(operator, key): values} in lower case, or None when the block is malformed."""
    if raw is None:
        return {}
    if not isinstance(raw, dict) or not raw:
        return None
    result: dict[tuple[str, str], list[str]] = {}
    for operator, keys in raw.items():
        if not isinstance(keys, dict) or not keys:
            return None
        for key, values in keys.items():
            items = [str(v).lower() if isinstance(v, bool) else v for v in as_list(values)]
            strings = _strings(items)
            if strings is None or any("${" in value for value in strings):
                return None
            if not _OPERATOR.fullmatch(str(operator)) or not _CONDITION_KEY.fullmatch(str(key)):
                return None
            result[(str(operator).lower(), str(key).lower())] = strings
    return result


def _narrow(conditions: dict[tuple[str, str], list[str]], own: frozenset[str]) -> tuple[Audience, tuple[str, ...]]:
    """What recognized conditions make of a statement that is open to everyone."""
    parties: list[str] = []
    narrowed, only_own = False, True
    for (operator, key), values in conditions.items():
        if operator not in _NARROWING_OPERATORS:
            return Audience.UNKNOWN, ()
        if key in _ACCOUNT_KEYS:
            accounts = values
        elif key in _ARN_KEYS:
            matches = [_ANY_ARN.fullmatch(value) for value in values]
            accounts = [match["account"] if match else "*" for match in matches]
        elif key in _ORGANIZATION_KEYS:
            if all(_ORGANIZATION.fullmatch(value) for value in values):
                narrowed, only_own = True, False
                parties.extend(values)
            elif not any(value == "*" for value in values):
                return Audience.UNKNOWN, ()
            continue
        else:
            return Audience.UNKNOWN, ()
        if any("*" in account or "?" in account or not account for account in accounts):
            continue  # a wildcard account cancels this condition
        if not all(_ACCOUNT.fullmatch(account) or account == OWN_ACCOUNT for account in accounts):
            return Audience.UNKNOWN, ()
        narrowed = True
        outside = [account for account in accounts if not _is_own(account, own)]
        only_own = only_own and not outside
        parties.extend(outside)
    if not narrowed:
        return Audience.PUBLIC, ()
    return (Audience.OWN if only_own else Audience.RESTRICTED), tuple(dict.fromkeys(parties))


def _grant(statement: dict, principal: dict, actions: list[str],
           conditions: dict[tuple[str, str], list[str]]) -> Optional[Grant]:
    """Only compare understood AWS principals and literal resource patterns."""
    if set(statement) - {"Sid", "Effect", "Action", "Principal", "Resource", "Condition"}:
        return None
    if set(principal) != {"AWS"}:
        return None
    names = _strings(principal["AWS"])
    if not names or any(_aws_principal(n, frozenset(), frozenset())[0] is Audience.UNKNOWN for n in names):
        return None
    resources = _strings(statement["Resource"]) if "Resource" in statement else []
    if resources is None or any(r != "*" and (not _ANY_ARN.fullmatch(r) or _computed(r)) for r in resources):
        return None
    if "Condition" in statement:
        if not conditions or _narrow(conditions, frozenset())[0] is Audience.UNKNOWN:
            return None
        if len(conditions) != sum(len(keys) for keys in statement["Condition"].values()):
            return None  # duplicate keys after case folding
        for (_, key), values in conditions.items():
            if any(_computed(v) or (key in _ARN_KEYS and v != "*" and not _ANY_ARN.fullmatch(v))
                   for v in values):
                return None
    return Grant(tuple(names), tuple(a.lower() for a in actions), tuple(resources),
                 tuple((op, key, tuple(values)) for (op, key), values in conditions.items()))


def _statement(statement: dict, relevant: tuple[str, ...], own: frozenset[str],
               local: frozenset[str]) -> PolicyAudience:
    def unknown(reason: str) -> PolicyAudience:
        return PolicyAudience(Audience.UNKNOWN, (), (), reason)

    actions = _strings(statement.get("Action"))
    if "NotAction" in statement:
        return unknown("NotAction is not evaluated")
    if actions is None or not all(_ACTION.fullmatch(action) for action in actions):
        return unknown("Action is missing or not literal")
    matched = tuple(a for a in actions
                    if relevant == ("*",) or any(aws_pattern_matches(r.lower(), a.lower()) for r in relevant))
    if not matched:
        return PolicyAudience(Audience.NONE, (), (), "no relevant action")
    if "NotPrincipal" in statement:
        return PolicyAudience(Audience.UNKNOWN, (), matched, "NotPrincipal is not evaluated")
    principal = statement.get("Principal")
    if principal == "*":
        principal = {"AWS": "*"}
    if not isinstance(principal, dict) or not principal:
        return PolicyAudience(Audience.UNKNOWN, (), matched, "Principal is missing or malformed")
    conditions = _conditions(statement.get("Condition"))
    if conditions is None:
        return PolicyAudience(Audience.UNKNOWN, (), matched, "Condition is malformed or not literal")

    found: list[tuple[Audience, str, tuple[str, ...]]] = []
    for kind, raw in principal.items():
        values = _strings(raw)
        if values is None:
            return PolicyAudience(Audience.UNKNOWN, (), matched, "Principal is missing or malformed")
        for value in values:
            if kind == "AWS":
                audience, account = _aws_principal(value, own, local)
                found.append((audience, value, (account,) if account else ()))
            elif kind == "Service":
                found.append((Audience.OWN if _SERVICE.fullmatch(value) else Audience.UNKNOWN, value, ()))
            elif kind == "Federated" and (value == _GITHUB or value.endswith(":oidc-provider/" + _GITHUB)):
                found.append((_github(conditions), "GitHub Actions", tuple(
                    "GitHub " + value for (_, key), values in conditions.items()
                    if key == _GITHUB + ":sub" for value in values)))
            else:
                found.append((Audience.UNKNOWN, kind, ()))

    result: list[tuple[Audience, str, tuple[str, ...]]] = []
    for audience, name, parties in found:
        if audience is Audience.PUBLIC and name != "GitHub Actions" and conditions:
            limits = {place: ranges for place, ranges in conditions.items()
                      if place != ("ipaddress", "aws:sourceip") or not open_families(ranges)}
            audience, parties = _narrow(limits, own) if limits else (Audience.PUBLIC, ())
        result.append((audience, name, parties))
    overall = widest(audience for audience, _, _ in result)
    names = tuple(dict.fromkeys(_short(name) for audience, name, _ in result if audience is overall))
    parties = tuple(dict.fromkeys(p for audience, _, ps in result if audience is overall for p in ps))
    others = tuple(dict.fromkeys(
        p for audience, name, ps in result if audience not in (overall, Audience.OWN, Audience.NONE)
        for p in (ps or (name,)) if p not in parties))
    return PolicyAudience(overall, names, matched, _REASONS[overall], parties,
                          _detail([name for _, name, _ in result], conditions), others,
                          _grant(statement, principal, actions, conditions))


def _detail(names: Iterable[str], conditions: dict[tuple[str, str], list[str]]) -> str:
    exact = json.dumps([sorted(names), sorted((key, sorted(values)) for key, values in conditions.items())],
                       sort_keys=True)
    return hashlib.sha256(exact.encode()).hexdigest()[:12]


ANYONE = _detail(["*"], {})   # `"Principal": "*"` with no condition


_REASONS = {
    Audience.PUBLIC: "open to anyone",
    Audience.UNKNOWN: "principal or condition could not be decided",
    Audience.EXTERNAL: "names another account",
    Audience.RESTRICTED: "open to anyone who meets a condition",
    Audience.OWN: "own account or AWS service",
    Audience.NONE: "no relevant action",
}


def _short(text: str) -> str:
    return text if len(text) <= 120 else text[:117] + "..."


def evaluate_audience(document: object, relevant_actions: Optional[Iterable[str]], own_accounts: Iterable[str] = (),
                      local_principals: Iterable[str] = ()) -> list[PolicyAudience]:
    """One entry per Allow statement of a normalized policy document; never collapsed.

    Deny statements are skipped: a Deny never lowers what an Allow grants here.
    `relevant_actions` are concrete action names; None means any action counts.
    """
    relevant = ("*",) if relevant_actions is None else tuple(relevant_actions)
    own, local = frozenset(own_accounts), frozenset(local_principals)
    statements = as_list(document.get("Statement")) if isinstance(document, dict) else []
    results = []
    for statement in statements:
        if not isinstance(statement, dict) or statement.get("Effect") not in ("Allow", "Deny"):
            results.append(PolicyAudience(Audience.UNKNOWN, (), (), "statement is malformed"))
        elif statement["Effect"] == "Allow":
            results.append(_statement(statement, relevant, own, local))
    return results


def has_deny(document: object) -> bool:
    statements = as_list(document.get("Statement")) if isinstance(document, dict) else []
    return any(isinstance(s, dict) and s.get("Effect") == "Deny" for s in statements)


# --- reading a policy from Terraform ---------------------------------------

_DOCUMENT_REFERENCE = re.compile(r"data\.aws_iam_policy_document\.([A-Za-z_][\w-]*)\.json")
_CALLER_TEMPLATE = re.compile(r"\$\{\s*data\.aws_caller_identity\.([A-Za-z_][\w-]*)\.account_id\s*\}")
_CALLER_BARE = re.compile(r'(?<![\w.${"])data\.aws_caller_identity\.([A-Za-z_][\w-]*)\.account_id(?![\w.\[])')
_BARE_ARN_REFERENCE = re.compile(r"aws_iam_(?:role|user)\.[A-Za-z_][\w-]*\.arn")
_RESOURCE_ARN = re.compile(r"aws_[a-z0-9_]+\.[A-Za-z_][\w-]*\.arn")
_ARN_TEMPLATE = re.compile(r"\$\{" + _RESOURCE_ARN.pattern + r"\}")
_STATEMENT_KEYS = {"sid", "effect", "actions", "not_actions", "resources", "not_resources", "principals",
                   "not_principals", "condition"}


def _all(config: ParsedConfig) -> list[TerraformResource]:
    return [*config.resources, *config.exposure_resources]


def _callers(config: ParsedConfig) -> frozenset[str]:
    """Names of `aws_caller_identity` data blocks that use the default provider."""
    return frozenset(r.name for r in config.exposure_resources
                     if r.type == CALLER_TYPE and "provider" not in r.attributes)


def _with_own_account(text: str, callers: frozenset[str]) -> str:
    def template(match: re.Match) -> str:
        return OWN_ACCOUNT if match[1] in callers else match[0]

    def bare(match: re.Match) -> str:
        return json.dumps(OWN_ACCOUNT) if match[1] in callers else match[0]

    text = _CALLER_TEMPLATE.sub(template, text)
    return _CALLER_BARE.sub(bare, text) if "jsonencode(" in text else text


def _data_value(value: object, callers: frozenset[str]) -> object:
    if isinstance(value, list):
        return [_data_value(item, callers) for item in value]
    if not isinstance(value, str):
        return value
    if _BARE_ARN_REFERENCE.fullmatch(value):
        return "${" + value + "}"
    caller = re.fullmatch(r"data\.aws_caller_identity\.([A-Za-z_][\w-]*)\.account_id", value)
    if caller and caller[1] in callers:
        return OWN_ACCOUNT
    if _computed(value):
        return "${" + value + "}"  # an expression: stays unresolved
    return _CALLER_TEMPLATE.sub(lambda m: OWN_ACCOUNT if m[1] in callers else m[0], value)


def _data_resource(value: object, callers: frozenset[str]) -> object:
    """Like `_data_value`, for resource addresses: the ARN of any resource may stand in them."""
    if isinstance(value, list):
        return [_data_resource(item, callers) for item in value]
    if isinstance(value, str):
        if _RESOURCE_ARN.fullmatch(value):
            return "${" + value + "}"
        if "${" in value and not _computed(_ARN_TEMPLATE.sub("", value)):
            return _CALLER_TEMPLATE.sub(lambda m: OWN_ACCOUNT if m[1] in callers else m[0], value)
    return _data_value(value, callers)


def _data_document(block: TerraformResource, callers: frozenset[str]) -> tuple[Optional[dict], Optional[str]]:
    """`data "aws_iam_policy_document"` as a JSON-shaped policy; unsupported constructs are not guessed."""
    extra = set(block.attributes) - {"statement", "version", "policy_id"}
    if extra:
        return None, f"policy document uses {sorted(extra)[0]}, which is not evaluated"
    statements = []
    for raw in as_list(block.get("statement")):
        if not isinstance(raw, dict) or set(raw) - _STATEMENT_KEYS:
            return None, "policy document statement uses a construct that is not evaluated"
        if not all(isinstance(raw.get(k, ""), str) and not _computed(raw.get(k, "")) for k in ("effect", "sid")):
            return None, "policy document statement uses a value that is not literal"
        statement: dict = {"Effect": raw.get("effect", "Allow")}
        for source, target in (("actions", "Action"), ("not_actions", "NotAction"),
                               ("resources", "Resource"), ("not_resources", "NotResource")):
            if source in raw:
                read = _data_resource if source.endswith("resources") else _data_value
                statement[target] = read(raw[source], callers)
        for source, target in (("principals", "Principal"), ("not_principals", "NotPrincipal")):
            if source not in raw:
                continue
            principal: dict[str, list] = {}
            for entry in as_list(raw[source]):
                if not isinstance(entry, dict) or not isinstance(entry.get("type"), str) or _computed(entry["type"]):
                    return None, "policy document principals block is malformed"
                identifiers = _data_value(as_list(entry.get("identifiers")), callers)
                principal.setdefault(entry["type"], []).extend(identifiers if isinstance(identifiers, list) else [])
            statement[target] = {"AWS": "*"} if principal == {"*": ["*"]} else principal
        if "condition" in raw:
            condition: dict[str, dict] = {}
            for entry in as_list(raw["condition"]):
                if not isinstance(entry, dict) or not all(
                        isinstance(entry.get(k), str) and not _computed(entry[k]) for k in ("test", "variable")):
                    return None, "policy document condition block is malformed"
                values = _data_value(as_list(entry.get("values")), callers)
                # Blocks with the same test and variable add up: the provider appends their values.
                merged = condition.setdefault(entry["test"], {}).setdefault(entry["variable"], [])
                merged.extend(values if isinstance(values, list) else [values])
            statement["Condition"] = condition
        statements.append(statement)
    return {"Statement": statements}, None


def fill_in_documents(config: ParsedConfig) -> None:
    """Put `data.aws_iam_policy_document.x.json` in the place where an IAM or bucket policy uses it.

    A document that cannot be read in full stays a reference, and the policy is reported.
    """
    documents: dict[str, list[TerraformResource]] = {}
    for block in config.exposure_resources:
        if block.type == DOCUMENT_TYPE:
            documents.setdefault(block.name, []).append(block)
    for resource in config.resources:
        raw = resource.get("policy")
        reference = _DOCUMENT_REFERENCE.fullmatch(raw.strip()) if isinstance(raw, str) else None
        found = documents.get(reference[1], []) if reference else []
        if len(found) == 1:
            document, _ = _data_document(found[0], frozenset() if _aliased(resource) else _callers(config))
            if document is not None:
                resource.attributes["policy"] = document


def resolve_policy(raw: object, config: ParsedConfig, own_known: bool = True) -> tuple[Optional[dict], Optional[str]]:
    """The policy document behind an attribute value, or the reason it cannot be read.

    `own_known` is False for a resource on an aliased provider: the default
    provider's account is then not known to be the resource's own.
    """
    callers = _callers(config) if own_known else frozenset()
    if isinstance(raw, str):
        reference = _DOCUMENT_REFERENCE.fullmatch(raw.strip())
        if reference:
            blocks = [r for r in config.exposure_resources if r.type == DOCUMENT_TYPE and r.name == reference[1]]
            if len(blocks) != 1:
                return None, "the referenced policy document is not in the input"
            return _data_document(blocks[0], callers)
        if raw.lstrip().startswith('{\\"'):
            raw = raw.replace('\\"', '"')  # a quoted JSON string keeps its escapes in the parser
        raw = _with_own_account(raw, callers)
    document, reason = evaluate_policy_document(raw)
    if document is None:
        return None, reason or "the value is not a literal policy document"
    return document, None


# --- IAM role trust ---------------------------------------------------------

@dataclass(frozen=True)
class RoleTrust:
    role: TerraformResource
    statements: tuple[PolicyAudience, ...] = ()
    unresolved: str = ""       # why the trust policy could not be read at all
    deny: bool = False
    document: Optional[dict] = field(default=None, repr=False, compare=False)

    @property
    def address(self) -> str:
        return self.role.module_address or self.role.address

    @property
    def audience(self) -> Audience:
        return Audience.UNKNOWN if self.unresolved else widest(s.audience for s in self.statements)


def _provider(resource: TerraformResource) -> str:
    """The provider a resource uses; `provider = aws` is the default one written out."""
    name = str(resource.get("provider") or "aws").strip()
    return name[2:-1].strip() if name.startswith("${") and name.endswith("}") else name


def _aliased(resource: TerraformResource) -> bool:
    return _provider(resource) != "aws"


def role_trusts(config: ParsedConfig) -> list[RoleTrust]:
    """Who may assume each IAM role in the input, including module and indexed roles."""
    resources = _all(config)
    local = frozenset(r.address for r in resources if r.type in ("aws_iam_role", "aws_iam_user"))
    results = []
    for role in resources:
        if role.type != "aws_iam_role":
            continue
        # A role on another provider may live in another account: nothing is known to be its own.
        aliased = _aliased(role)
        local = frozenset(r.address for r in resources if r.type in ("aws_iam_role", "aws_iam_user")
                          and _provider(r) == _provider(role))
        if "assume_role_policy" not in role.attributes:
            continue  # Terraform requires it; a plan marks an unknown one, which the plan reader reports
        if role.get("assume_role_policy") is None:
            results.append(RoleTrust(role, unresolved="assume_role_policy is null"))
            continue
        document, reason = resolve_policy(role.get("assume_role_policy"), config,
                                          own_known=not aliased)
        statements = as_list(document.get("Statement")) if document else []
        if document is not None and not statements:
            reason = "the trust policy has no statements"
        if reason:
            results.append(RoleTrust(role, unresolved=reason))
        else:
            results.append(RoleTrust(role, tuple(evaluate_audience(document, TRUST_ACTIONS, (), local)),
                                     deny=has_deny(document), document=document))
    return results


def trust_diagnostics(config: ParsedConfig) -> list[Diagnostic]:
    """Blocking notes for trust policies whose audience could not be decided."""
    findings = []
    for trust in role_trusts(config):
        def note(code: str, message: str) -> Diagnostic:
            return Diagnostic(code, message, resource=trust.address, attribute="assume_role_policy",
                              source_file=_source(trust.role))
        if trust.unresolved:
            findings.append(note(TRUST_POLICY_UNRESOLVED,
                                 f"Who can assume this role could not be decided: {trust.unresolved}."))
        for statement in trust.statements:
            if statement.audience is Audience.UNKNOWN:
                findings.append(note(TRUST_POLICY_UNRESOLVED,
                                     f"Who can assume this role could not be decided: {statement.reason}."))
        if trust.deny:
            findings.append(note("IAM_DENY_NOT_EVALUATED",
                                 "Explicit deny precedence is not evaluated; the allow statements are reported as written."))
    return findings


def _source(resource: TerraformResource) -> str:
    from blastradius.parser.coverage import safe_source
    return safe_source(resource.source_file)


_NAMES = re.compile(r"(?<![\w.])(var\.[A-Za-z_][\w-]*|local\.[A-Za-z_][\w-]*|data\.[a-z0-9_]+\.[A-Za-z_][\w-]*"
                    r"|module\.[A-Za-z_][\w-]*|aws_[a-z0-9_]+\.[A-Za-z_][\w-]*)")


_CALLS = re.compile(r"(?<![\w.])([a-z][a-z0-9_]*)\s*\(")
_READ = re.compile(_NAMES.pattern + r"(?:\.[A-Za-z_][\w-]*|\[\d+\])*")
_KEY = re.compile(r"(?<![\w.])[A-Za-z_][\w-]*\s*(?:=(?![=>])|:)")
_WORD = re.compile(r"(?<![\w.])(?:jsonencode|true|false|null)(?![\w.])")


def _expression(text: str, start: int) -> tuple[bool, int]:
    """Read one expression from `start` to its closing brace: (fully recognized, index after it)."""
    code, depth, index, fine = [], 0, start, True
    while index < len(text):
        char = text[index]
        if char == '"':
            index += 1
            while index < len(text) and text[index] != '"':
                if text[index] == "\\":
                    index += 1
                elif text.startswith("${", index) and not text.startswith("$${", index - 1):
                    inner, index = _expression(text, index + 2)
                    fine = fine and inner
                    continue
                index += 1
            code.append(" ")
        elif char == "{":
            depth += 1
        elif char == "}":
            if depth == 0:
                break
            depth -= 1
        else:
            code.append(char)
        index += 1
    else:
        return False, index
    rest = _WORD.sub(" ", _KEY.sub(" ", _READ.sub(" ", "".join(code))))
    return fine and not re.search(r"[A-Za-z_]", rest), index + 1


def references_recognized(value: object) -> bool:
    """Whether every `${...}` in a raw HCL value holds only references this module reads.

    Other spellings of a reference, such as `local["p"]` or `(local).p`, are valid
    Terraform that `_NAMES` does not find, so a value that contains one is not known.
    """
    if isinstance(value, dict):
        return all(references_recognized(item) for item in value.values())
    if isinstance(value, list):
        return all(references_recognized(item) for item in value)
    if not isinstance(value, str):
        return True
    index = value.find("${")
    while index >= 0:
        if index and value[index - 1] == "$":
            index = value.find("${", index + 2)
            continue
        fine, end = _expression(value, index + 2)
        if not fine:
            return False
        index = value.find("${", end)
    return True


def _raw(text: Optional[str]) -> object:
    """The parsed form of a recorded definition; unreadable text is not recognized."""
    try:
        return json.loads(text) if text is not None else "${?}"
    except ValueError:
        return "${?}"  # a name defined twice


def trust_sources(config: ParsedConfig) -> dict[str, Optional[str]]:
    """A fingerprint of each role's trust expression and everything it refers to.

    None unless the expression and everything it refers to consists of literals,
    `jsonencode`, locals, policy documents and resources defined in the compared
    files. A variable, any other function call (`file`, `templatefile`), any other
    data source, a module output or a plan gives None.
    """
    definitions = config.definitions
    result: dict[str, Optional[str]] = {}
    for role in _all(config):
        if role.type != "aws_iam_role":
            continue
        address = role.module_address or role.address
        text = json.dumps(role.get("assume_role_policy"), sort_keys=True, default=str)
        if definitions is None or role.get("assume_role_policy") is None:
            result[address] = None
            continue
        seen: dict[str, str] = {}
        pending = [text]
        own = _raw(definitions.get(address))
        known = references_recognized(own.get("assume_role_policy") if isinstance(own, dict) else own)
        while pending and known:
            current = pending.pop()
            if any(name != "jsonencode" for name in _CALLS.findall(current)):
                known = False  # file(), templatefile() and the like read something this input does not show
                break
            for name in _NAMES.findall(current):
                if name in seen:
                    continue
                # A variable can be set from a .tfvars file or the command line, and a data source
                # other than these two reads something outside the compared files.
                if name.startswith("var.") or (name.startswith("data.") and not name.startswith(
                        (DOCUMENT_TYPE + ".", CALLER_TYPE + "."))) or name not in definitions:
                    known = False
                    break
                seen[name] = definitions[name]
                pending.append(definitions[name])
                # A resource is named for its ARN only; a local or a document is read in full.
                if name.startswith(("local.", "data.")) and not references_recognized(_raw(definitions[name])):
                    known = False
                    break
        result[address] = json.dumps([text, sorted(seen.items())]) if known else None
    return result


# --- Resource access policies ----------------------------------------

RESOURCE_POLICY_UNRESOLVED = "RESOURCE_POLICY_UNRESOLVED"
KMS_ACTIONS = tuple("kms:" + name for name in (
    "Decrypt", "ReEncryptFrom", "ReEncryptTo", "GenerateDataKey", "GenerateDataKeyWithoutPlaintext",
    "GenerateDataKeyPair", "GenerateDataKeyPairWithoutPlaintext", "CreateGrant", "PutKeyPolicy",
    "ScheduleKeyDeletion", "DisableKey"))
SNS_ACTIONS = tuple("sns:" + name for name in (
    "Subscribe", "Publish", "AddPermission", "SetTopicAttributes", "DeleteTopic"))
SECRET_ACTIONS = tuple("secretsmanager:" + name for name in (
    "GetSecretValue", "BatchGetSecretValue", "PutSecretValue", "UpdateSecret", "UpdateSecretVersionStage",
    "DeleteSecret", "RestoreSecret", "RotateSecret", "CancelRotateSecret", "PutResourcePolicy",
    "GetResourcePolicy", "DeleteResourcePolicy", "ReplicateSecretToRegions", "RemoveRegionsFromReplication",
    "StopReplicationToReplica", "TagResource", "UntagResource"))
SQS_ACTIONS = tuple("sqs:" + name for name in (
    "SendMessage", "SendMessageBatch", "ReceiveMessage", "DeleteMessage", "DeleteMessageBatch",
    "PurgeQueue", "DeleteQueue", "ChangeMessageVisibility", "ChangeMessageVisibilityBatch",
    "SetQueueAttributes", "AddPermission", "RemovePermission", "StartMessageMoveTask",
    "CancelMessageMoveTask", "TagQueue", "UntagQueue"))
ECR_ACTIONS = tuple("ecr:" + name for name in (
    "BatchGetImage", "GetDownloadUrlForLayer", "BatchCheckLayerAvailability", "InitiateLayerUpload",
    "UploadLayerPart", "CompleteLayerUpload", "PutImage", "BatchDeleteImage", "DeleteRepository",
    "SetRepositoryPolicy", "DeleteRepositoryPolicy", "PutLifecyclePolicy", "DeleteLifecyclePolicy",
    "BatchImportUpstreamImage", "ReplicateImage"))


S3_ACTIONS = tuple("s3:" + name for name in (
    "GetObject", "GetObjectVersion", "PutObject", "DeleteObject", "DeleteObjectVersion", "ListBucket",
    "ListBucketVersions", "ListBucketMultipartUploads", "AbortMultipartUpload", "RestoreObject", "ReplicateObject",
    "ReplicateDelete", "PutObjectAcl", "PutObjectVersionAcl", "PutObjectTagging", "DeleteObjectTagging",
    "PutObjectRetention", "PutObjectLegalHold", "BypassGovernanceRetention", "ObjectOwnerOverrideToBucketOwner",
    "PutBucketPolicy", "DeleteBucketPolicy", "PutBucketAcl", "PutBucketPublicAccessBlock",
    "PutBucketOwnershipControls", "PutBucketVersioning", "PutLifecycleConfiguration", "PutReplicationConfiguration",
    "PutEncryptionConfiguration", "PutBucketCORS", "PutBucketLogging", "PutBucketNotification", "PutBucketWebsite",
    "PutBucketTagging", "DeleteBucket", "DeleteBucketWebsite"))


def has_relevant_action(service: str, actions: Iterable[str]) -> bool:
    """Whether any of the action patterns covers an action on the service's list."""
    relevant = next(grants for key, _, _, grants in POLICY_OWNERS.values() if key == service)
    return any(a == "*" or aws_pattern_matches(r.lower(), a.lower()) for a in actions for r in relevant)


# owner type -> (short name, separate policy type, attribute that names the owner, relevant actions)
POLICY_OWNERS = {
    "aws_sqs_queue": ("sqs", "aws_sqs_queue_policy", "queue_url", SQS_ACTIONS),
    "aws_secretsmanager_secret": ("secret", "aws_secretsmanager_secret_policy", "secret_arn", SECRET_ACTIONS),
    "aws_ecr_repository": ("ecr", "aws_ecr_repository_policy", "repository", ECR_ACTIONS),
    "aws_kms_key": ("kms", "aws_kms_key_policy", "key_id", KMS_ACTIONS),
    "aws_sns_topic": ("sns", "aws_sns_topic_policy", "arn", SNS_ACTIONS),
    "aws_s3_bucket": ("s3", "aws_s3_bucket_policy", "bucket", S3_ACTIONS),
}
POLICY_TYPES = frozenset(POLICY_OWNERS) | {separate for _, separate, _, _ in POLICY_OWNERS.values()}
_OWNER_REFERENCE = re.compile(r"(?:\$\{)?\s*(aws_[a-z0-9_]+\.[A-Za-z_][\w-]*)\.(id|arn|key_id|url|name|bucket)\s*\}?")


@dataclass(frozen=True)
class AccessPolicy:
    """One inline or separate resource policy."""
    service: str
    carrier: TerraformResource  # the resource that has the `policy` attribute
    subject: str               # the owner address, or the carrier when the link is not known
    linked: bool
    statements: tuple[PolicyAudience, ...] = ()   # audiences for the relevant actions
    any_action: tuple[PolicyAudience, ...] = ()   # audiences when every action counts
    unresolved: str = ""
    deny: bool = False
    both: bool = False         # the same resource also has the other kind of policy
    target: str = ""           # what an unlinked policy says it belongs to
    document: Optional[dict] = field(default=None, repr=False, compare=False)

    @property
    def address(self) -> str:
        return self.carrier.module_address or self.carrier.address


def _disabled(resource: TerraformResource) -> bool:
    return resource.get("count") in (0, "0")


def _address(resource: TerraformResource) -> str:
    return resource.module_address or resource.address


_IDENTIFIERS = {
    "queue_url": ("url", "id"),
    "secret_arn": ("arn", "id"),
    "repository": ("name", "id"),
    "bucket": ("id", "bucket"),
}


def _owners(value: object, link: str, candidates: list[TerraformResource]) -> list[TerraformResource]:
    """Match the owner by a direct reference or a known identifier."""
    if not isinstance(value, str) or not value:
        return []
    reference = _OWNER_REFERENCE.fullmatch(value.strip())
    identifiers = _IDENTIFIERS.get(link, ("id", "arn", "key_id"))
    if reference:
        return [c for c in candidates if c.address == reference[1] and reference[2] in identifiers]
    if link in _IDENTIFIERS and _EXPRESSION.search(value):
        return []
    return [c for c in candidates
            if value in {str(c.get(name)) for name in identifiers if c.get(name)}]


def access_policies(config: ParsedConfig) -> list[AccessPolicy]:
    """Every resource access policy in the input, with who it lets in."""
    resources = _all(config)
    results: list[AccessPolicy] = []
    for owner_type, (service, separate_type, link, actions) in POLICY_OWNERS.items():
        owners = [r for r in resources if r.type == owner_type and not _disabled(r)]
        separate = [(r, _owners(r.get(link), link, owners)) for r in resources
                    if r.type == separate_type and not _disabled(r)]
        covered = Counter(_address(found[0]) for _, found in separate if len(found) == 1)
        # ECR only accepts a separate policy. The parser diagnoses an inline ECR or S3 policy.
        inline = {_address(r) for r in owners if service not in ("ecr", "s3") and "policy" in r.attributes}
        entries = [(r, _address(r), True, bool(covered[_address(r)])) for r in owners if _address(r) in inline]
        for carrier, found in separate:
            linked = len(found) == 1
            subject = _address(found[0]) if linked else _address(carrier)
            both = linked and (subject in inline or covered[subject] > 1)
            entries.append((carrier, subject, linked, both))
        for carrier, subject, linked, both in entries:
            aliased = _aliased(carrier)
            known = frozenset(r.address for r in resources if r.type in ("aws_iam_role", "aws_iam_user")
                              and _provider(r) == _provider(carrier))
            document, reason = (None, "the policy is null or not known yet") if carrier.get("policy") is None \
                else resolve_policy(carrier.get("policy"), config, own_known=not aliased)
            if document is not None and not as_list(document.get("Statement")):
                reason = "the policy has no statements"
            # A service or named principal can bypass condition narrowing. Still
            # flag unknown conditions on these policies, even for those principals.
            if document is not None and link in _IDENTIFIERS:
                for statement in as_list(document.get("Statement")):
                    if isinstance(statement, dict) and "Condition" in statement:
                        conditions = _conditions(statement["Condition"])
                        if not conditions or _narrow(conditions, frozenset())[0] is Audience.UNKNOWN:
                            reason = "the policy condition is not understood"
                            break
            target = "" if linked else str(carrier.get(link))
            results.append(AccessPolicy(
                service, carrier, subject, linked,
                tuple(evaluate_audience(document, actions, (), known)),
                tuple(evaluate_audience(document, None, (), known)),
                unresolved=reason or "", deny=has_deny(document), both=both, target=target, document=document))
    return results


def access_diagnostics(config: ParsedConfig) -> list[Diagnostic]:
    """Notes for access policies that could not be decided or linked."""
    findings = []
    for policy in access_policies(config):
        def note(code: str, message: str, attribute: str = "policy", blocks: bool = True) -> Diagnostic:
            return Diagnostic(code, message, resource=policy.address, attribute=attribute,
                              source_file=_source(policy.carrier), blocks_analysis=blocks)
        if policy.service == "s3" and (policy.unresolved or policy.carrier in config.resources and any(
                "NotPrincipal" in s or "NotAction" in s for s in policy_statements(
                    parse_policy_document(policy.carrier.get("policy"))))):
            continue   # parser.coverage already reports these for bucket policies
        reasons = [policy.unresolved] if policy.unresolved else list(dict.fromkeys(
            s.reason for s in policy.any_action if s.audience is Audience.UNKNOWN))
        for reason in reasons:
            findings.append(note(RESOURCE_POLICY_UNRESOLVED, f"Who this policy lets in could not be decided: {reason}."))
        if policy.service == "s3":
            continue   # links, repeated policies and denies of buckets are reported by parser.coverage
        public = any(s.audience is Audience.PUBLIC for s in policy.any_action)
        owner = "key or topic" if policy.service in ("kms", "sns") else "resource"
        if not policy.linked and (not public or policy.service not in ("kms", "sns")):
            findings.append(note("UNRESOLVED_RELATIONSHIP", f"The {owner} this policy belongs to is not in the "
                                 "model, or more than one matches.", POLICY_OWNERS_LINK[policy.carrier.type]))
        if policy.both:
            findings.append(note("AMBIGUOUS_CONTROL", f"This {owner} has more than one policy; each one is "
                                 "evaluated, but only one of them applies in AWS."))
        if policy.deny:
            findings.append(note("IAM_DENY_NOT_EVALUATED", "Explicit deny precedence is not evaluated; the allow "
                                 "statements are reported as written."))
    return findings


POLICY_OWNERS_LINK = {separate: link for _, separate, link, _ in POLICY_OWNERS.values()}

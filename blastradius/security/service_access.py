"""What policies allow to an AWS service, compared between the two sides of a change.

A service such as `events.amazonaws.com` counts as your own: that it is let in is normal, and gives no finding. But the
service works for every AWS customer. A condition such as `aws:SourceArn` is what makes it act for you alone, so a change that takes
the condition away, or that lets the service do more than before, needs a person.
"""

from __future__ import annotations

import re
from typing import Iterable, List, Mapping, Optional

from blastradius.parser.models import ParsedConfig, Risk
from blastradius.parser.values import as_list
from blastradius.security.exposures import WEAKER_PROTECTION, ExposureFinding, _covers, _shown, _value_covers
from blastradius.security.resource_policy import Grant, access_policies, role_trusts

ServiceGrants = Mapping[tuple[str, str], Optional[tuple[Grant, ...]]]

_NARROWING = {"stringequals", "stringlike", "arnequals", "arnlike"}
_OF_ONE_CUSTOMER = {name.lower(): name for name in (
    "aws:SourceArn", "aws:SourceAccount", "aws:SourceOwner", "aws:SourceOrgID", "aws:SourceOrgPaths", "aws:PrincipalOrgID",
    "kms:CallerAccount")}
_CLOUDFRONT = "cloudfront.amazonaws.com"
_A_WHOLE_BUCKET = re.compile(r"(?:\$\{[^{}]+\}|arn:aws[\w-]*:s3:::[^/*]+)/\*")


def of_services(document: object) -> tuple[Grant, ...]:
    """The Allow statements of a policy document that name AWS services. Values that are not literal stay as they are written."""
    found = []
    for statement in as_list(document.get("Statement")) if isinstance(document, dict) else []:
        if not isinstance(statement, dict) or statement.get("Effect") != "Allow" or not isinstance(statement.get("Principal"), dict):
            continue
        services = tuple(str(name) for name in as_list(statement["Principal"].get("Service")) if name)
        if not services:
            continue
        conditions = []
        for operator, keys in (raw.items() if isinstance(raw := statement.get("Condition"), dict) else ()):
            for key, values in (keys.items() if isinstance(keys, dict) else ()):
                conditions.append((str(operator).lower(), str(key).lower(), tuple(map(str, as_list(values)))))
        actions = ("*",) if "NotAction" in statement else tuple(str(a).lower() for a in as_list(statement.get("Action")))
        resources = ("*",) if "NotResource" in statement else tuple(str(r) for r in as_list(statement.get("Resource")) if r)
        found.append(Grant(services, actions, resources, tuple(conditions)))
    return tuple(found)


def service_grants(config: ParsedConfig) -> dict[tuple[str, str], Optional[tuple[Grant, ...]]]:
    """`{(kind of policy, what it belongs to): what it allows to services}`; None for a policy that could not be read."""
    found: dict[tuple[str, str], Optional[tuple[Grant, ...]]] = {}
    for trust in role_trusts(config):
        found[("role", trust.address)] = None if trust.unresolved else of_services(trust.document)
    for policy in access_policies(config):
        key = (policy.service, policy.subject)
        known = found.get(key, ())
        found[key] = None if policy.document is None or known is None else known + of_services(policy.document)
    return found


def _limits(old: Grant, new: Grant) -> list[str]:
    """The conditions of `old` that `new` does not have, or has with other values."""
    lost = []
    for operator, key, values in old.conditions:
        # In `StringEquals` a `*` is a character like any other.
        same = [now for op, name, now in new.conditions if name == key and (
            op == operator or {op, operator} <= _NARROWING and not (operator == "stringequals" and any(re.search(r"[*?]", v) for v in now)))]
        if not any(all(any(_value_covers(operator, have, value) for have in values) for value in now) for now in same):
            lost.append(key)
    return lost


def _still_there(key: str, new: Grant) -> bool:
    """Whether a condition on `key` stays, with another value that still says something."""
    return any(name == key and op in _NARROWING and now
               and (op == "stringequals" or not any(re.fullmatch(r"[*?]+", value) for value in now))   # there a `*` is only a character
               for op, name, now in new.conditions)


def _named(keys: Iterable[str]) -> str:
    return _shown(", ".join(_OF_ONE_CUSTOMER.get(key, key) for key in keys))


def _reaches(kind: str, old: Grant, new: Grant) -> bool:
    """Whether `old` was for the same things. Only a bucket has parts: another policy belongs to one thing."""
    if kind != "s3" or any(map(_A_WHOLE_BUCKET.fullmatch, old.resources)):
        return True
    return all(any(_covers(have, resource) for have in old.resources) for resource in new.resources)


def _finding(subject: str, service: str, title: str, detail: str, fix: str) -> ExposureFinding:
    return ExposureFinding(
        kind=WEAKER_PROTECTION, title=f"{subject}: {title}", detail=detail, current=f"Service {service}", fix=fix,
        severity=Risk.MEDIUM, resource=subject, subject=subject, scope=service)


_ONLY_YOURS = "Add a condition on aws:SourceArn or aws:SourceAccount, so that the service acts for your account only."


def wider_service_access(before: ServiceGrants, after: ServiceGrants, renamed: Mapping[str, str]) -> List[ExposureFinding]:
    """One finding for each service that a policy, which was there before, now allows more."""
    old: dict[tuple[str, str], Optional[tuple[Grant, ...]]] = {
        (kind, renamed.get(subject, subject)): grants for (kind, subject), grants in before.items()}
    findings = []
    for (kind, subject), grants in sorted(after.items()):
        had = old.get((kind, subject), ())
        for service in sorted({name for grant in grants or () for name in grant.principals}):
            now = [grant for grant in grants or () if service in grant.principals]
            earlier = [grant for grant in had or () if service in grant.principals]
            anybody = [grant for grant in now if not any(key in _OF_ONE_CUSTOMER for _, key, _ in grant.conditions)]
            detail = f"The policy lets in the AWS service {service}, which works for every AWS customer."
            if earlier:
                lost, changed, more, wide = _more(kind, earlier, now)
                if lost:
                    findings.append(_finding(subject, service, f"the AWS service {service} is no longer limited by {_named(lost)}",
                                             detail + " A condition that limited it was removed or lets in everything now.", _ONLY_YOURS))
                elif changed:
                    findings.append(_finding(
                        subject, service, f"the AWS service {service} is limited by another value of {_named(changed)}",
                        detail + " The condition that limits it has another value now, so it can let in what it did not let in before.",
                        "Check that the new value is yours and names no more than this service needs."))
                elif more or wide:
                    findings.append(_finding(
                        subject, service, f"the AWS service {service} may "
                        + (f"do more than before ({_shown(', '.join(more))})" if more else "use more of the bucket than before"),
                        detail, "Allow only the actions that this service needs."))
            elif anybody and had is None and kind != "role":   # a role for a service has no condition as a rule
                findings.append(_finding(subject, service, f"the AWS service {service} is let in without a condition",
                                         detail + " The policy before this change could not be read.", _ONLY_YOURS))
            elif anybody and service == _CLOUDFRONT and kind in ("s3", "kms"):
                findings.append(_finding(subject, service, "every CloudFront distribution is let in, also those of other AWS customers",
                                         detail, _ONLY_YOURS))
    return findings


def _more(kind: str, earlier: Iterable[Grant], now: Iterable[Grant]) -> tuple[list[str], list[str], list[str], bool]:
    """What the service may do now and could not before: conditions that are gone, or changed, new actions, more of a bucket."""
    earlier = list(earlier)
    lost: set[str] = set()
    changed: set[str] = set()
    more: set[str] = set()
    wide = False
    for grant in now:
        for action in grant.actions:
            had = [old for old in earlier if any(_covers(have, action) for have in old.actions)]
            if any(not _limits(old, grant) and _reaches(kind, old, grant) for old in had):
                continue
            if not had:
                more.add(action)
            elif not any(not _limits(old, grant) for old in had):
                closest: list[str] = min((_limits(old, grant) for old in had), key=len)
                changed.update(key for key in closest if _still_there(key, grant))
                lost.update(key for key in closest if not _still_there(key, grant))
            else:
                wide = True
    return sorted(lost), sorted(changed), sorted(more), wide

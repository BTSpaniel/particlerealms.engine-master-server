# SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha
"""Admission-bound replay auditors for conserved, funded work payments.

An auditor is an explicitly trusted operator, not a claim that another wallet,
device, or matching digest proves independence. The selected operator must run
the replay honestly. These checks do not establish blockchain consensus or
protect against collusion by the settlement authority's trusted auditors.
"""
from .contracts import exact, identifier, integer, require

VERIFICATION_POLICY_FORMAT = "particle-work-verification-policy-v1"


def _policy_shape(value):
    exact(value, {"format", "auditorOperatorIds", "minimumAuditors"})
    require(value["format"] == VERIFICATION_POLICY_FORMAT, "verification-policy-format-invalid")
    auditors = value["auditorOperatorIds"]
    require(type(auditors) is list and 1 <= len(auditors) <= 128, "verification-auditors-invalid")
    for operator_id in auditors:
        identifier(operator_id)
    require(len(auditors) == len(set(auditors)), "verification-auditor-duplicate")
    minimum = integer(value["minimumAuditors"], 1, 2)
    require(len(auditors) >= minimum, "verification-auditor-count-invalid")
    return {"format": VERIFICATION_POLICY_FORMAT, "auditorOperatorIds": list(auditors), "minimumAuditors": minimum}


def validate_verification_policy(value, operators):
    """Validate deployment membership; several Passport aliases may share an operator."""
    policy = _policy_shape(value)
    validators = {row["operatorId"] for row in operators if "validator" in row["roles"]}
    require(set(policy["auditorOperatorIds"]) <= validators, "verification-auditor-not-admitted-validator")
    return policy


def effective_verification_policy(config):
    """New production demand requires auditors; qualification waiver is explicit.

    A missing policy on a previously accepted job is handled by its pinned terms
    at settlement/reassignment, never through this new-demand entry point.
    """
    if "verification" in config.policy:
        return validate_verification_policy(config.policy["verification"], config.operators)
    require(config.policy.get("hostingEnvironment", "production") == "qualification", "verification-policy-required", 403)
    return None


def select_verifiers(candidates, excluded_operator_ids, policy):
    """Choose two distinct operators in caller preference/price order.

    Deduplicating aliases preserves their cheapest/preferred eligible admission.
    The first qualifying pair keeps that order while ensuring reserved auditor
    slots cannot be taken by cheaper ordinary verifier offers.
    """
    rule = _policy_shape(policy) if policy is not None else None
    excluded, distinct = set(excluded_operator_ids), []
    for candidate in candidates:
        operator_id = candidate["operatorId"]
        if operator_id not in excluded and "validator" in candidate["roles"]:
            distinct.append(candidate)
            excluded.add(operator_id)
    auditors = set(rule["auditorOperatorIds"]) if rule else set()
    minimum = rule["minimumAuditors"] if rule else 0
    if len(distinct) < 2:
        return None
    if minimum == 0:
        return distinct[:2]
    admitted_auditors = [row for row in distinct if row["operatorId"] in auditors]
    if len(admitted_auditors) < minimum:
        return None
    if minimum == 2:
        return admitted_auditors[:2]
    first = distinct[0]
    return [first, distinct[1] if first["operatorId"] in auditors else admitted_auditors[0]]


def verify_auditor_quorum(policy, validators, requester_operator_id, worker_operator_id):
    """Recheck the accepted policy against actual, currently admitted verifiers."""
    operator_ids = {row["operatorId"] for row in validators}
    require(len(validators) == 2 and len(operator_ids) == 2
            and not operator_ids.intersection({requester_operator_id, worker_operator_id})
            and all("validator" in row["roles"] for row in validators), "operator-independence-invalid", 409)
    if policy is not None:
        rule = _policy_shape(policy)
        require(len(operator_ids.intersection(rule["auditorOperatorIds"])) >= rule["minimumAuditors"], "auditor-quorum-required", 409)

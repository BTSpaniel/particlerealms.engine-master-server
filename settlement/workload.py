# SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha
"""Bound untrusted pilot inputs without executing physics in the payment service."""
import json
import math
import re

from .contracts import content_id, digest_id, exact, integer, require, SettlementError


def finite_json(text, limit):
    require(type(text) is str and len(text.encode("utf-8")) <= limit, "workload-size-invalid")
    def pairs(items):
        result = {}
        for key, value in items:
            require(key not in result, "duplicate-json-key")
            result[key] = value
        return result
    try:
        value = json.loads(text, object_pairs_hook=pairs,
                           parse_constant=lambda _: (_ for _ in ()).throw(SettlementError("nonfinite-number")))
    except (ValueError, RecursionError) as error:
        raise SettlementError("workload-json-invalid") from error
    def walk(item, depth=0):
        require(depth <= 20, "workload-depth-invalid")
        if type(item) in (int, float):
            require(math.isfinite(item) and abs(item) <= 1e100, "workload-number-invalid")
        elif type(item) is dict:
            require(len(item) <= 128, "workload-object-invalid")
            for key, child in item.items():
                require(type(key) is str and len(key) <= 128, "workload-key-invalid")
                walk(child, depth + 1)
        elif type(item) is list:
            require(len(item) <= 4096, "workload-array-invalid")
            for child in item:
                walk(child, depth + 1)
        else:
            require(item is None or type(item) in (str, bool), "workload-value-invalid")
    walk(value)
    return value


def bounded_snapshot(value):
    require(type(value) is dict and value.get("format") == "particle-realms/blast-family"
            and value.get("version") == 2, "snapshot-format-invalid")
    graph = value.get("graph")
    require(type(graph) is dict, "snapshot-graph-invalid")
    chunks, bonds = graph.get("chunks"), graph.get("bonds")
    require(type(chunks) is list and 1 <= len(chunks) <= 256, "snapshot-chunks-invalid")
    require(type(bonds) is list and len(bonds) <= 1024, "snapshot-bonds-invalid")
    require(type(value.get("operations")) is list and len(value["operations"]) <= 4096, "snapshot-history-invalid")
    stress = graph.get("stress", {})
    require(type(stress) is dict and stress.get("physicalLoads", False) is False, "physical-loads-not-supported")
    settings = stress.get("settings", {})
    require(type(settings) is dict, "snapshot-settings-invalid")
    integer(settings.get("maxSolverIterationsPerFrame", 1000), 1, 1000)
    return len(chunks), len(bonds)


def validate_input(payload, policy):
    if payload["workloadKind"] == "rigid-reset-v1":
        from .hosting import validate_hosting_input
        return validate_hosting_input(payload, policy)
    if payload["workloadKind"] == "realm-host-live-v1":
        from .hosting import validate_realm_live_input
        return validate_realm_live_input(payload, policy)
    require(payload["mode"] == "batch", "scalar-live-mode-not-qualified", 403)
    require(payload["workloadKind"] == "blast-scalar-v1", "workload-not-supported")
    digest_id(payload["inputDigest"]); digest_id(payload["runtimeManifestDigest"]); digest_id(payload["checkpointDigest"])
    require(payload["inputDigest"] == content_id(payload["inputCanonical"], "particle-currency.workload", "particle-contribution-workload-v1"), "input-digest-invalid")
    value = finite_json(payload["inputCanonical"], policy["maximumInputBytes"])
    exact(value, {"kind", "runtimeManifest", "checkpoint", "operations"})
    require(value["kind"] == payload["workloadKind"], "workload-kind-invalid")
    manifest = exact(value["runtimeManifest"], {"moduleSha256", "wasmSha256", "adapterVersion"})
    require(manifest["adapterVersion"] == "blast-scalar-adapter-v1", "runtime-version-invalid")
    require(all(type(manifest[key]) is str and re.fullmatch(r"[0-9a-f]{64}", manifest[key]) for key in ("moduleSha256", "wasmSha256")), "runtime-hash-invalid")
    runtime_id = content_id(manifest, "particle.contribution.physics", "particle-physics-contribution-v1")
    require(runtime_id == payload["runtimeManifestDigest"] == policy["runtimeManifestDigest"], "runtime-not-approved", 403)
    chunks, bonds = bounded_snapshot(value["checkpoint"])
    operations = value["operations"]
    require(type(operations) is list and len(operations) <= 256, "operations-invalid")
    for operation in operations:
        require(type(operation) is list and operation, "operation-invalid")
        if operation[0] == "stress":
            require(len(operation) == 2 and type(operation[1]) is list and len(operation[1]) == chunks * 3
                    and all(type(number) in (int, float) for number in operation[1]), "stress-operation-invalid")
        else:
            require(len(operation) == 3 and operation[0] == "damage", "operation-not-supported")
            integer(operation[1], 0, bonds - 1)
            require(type(operation[2]) in (int, float) and operation[2] >= 0, "damage-invalid")
    # The signed input STRING binds the exact checkpoint. Native validators also
    # recompute its ECMAScript canonical digest; Python must not reserialize floats.
    return value


def validate_result(payload, spec, limit):
    if spec["workloadKind"] == "rigid-reset-v1":
        from .hosting import validate_hosting_result
        return validate_hosting_result(payload, spec, limit)
    digest_id(payload["resultDigest"])
    require(payload["resultDigest"] == content_id(payload["resultCanonical"], "particle-currency.result", "particle-contribution-result-v1"), "result-digest-invalid")
    value = finite_json(payload["resultCanonical"], limit)
    exact(value, {"kind", "jobId", "assignmentEpoch", "inputDigest", "runtimeManifestDigest", "checkpointDigest", "finalSnapshot"})
    require(value["kind"] == "blast-scalar-result-v1" and all(value[key] == spec[key] for key in ("jobId", "assignmentEpoch", "inputDigest", "runtimeManifestDigest", "checkpointDigest")), "result-binding-invalid")
    bounded_snapshot(value["finalSnapshot"])

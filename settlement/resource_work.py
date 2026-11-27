# SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha
"""Bounded input-derived resource units and independently checkable evidence shapes."""
import base64
import binascii
import hashlib
import math
import re

from .contracts import canonical, content_id, digest_id, exact, identifier, integer, passport_id, parse_json, require, units
from .workload import validate_input, validate_result


# This qualification profile pins the same isolated native runtime and scene
# used by the physics-sharing demo. Measurements never enter billable units.
PHYSICS_SHARING_KIND = "physics-sharing-batch-v1"
PHYSICS_SHARING_MANIFEST = {
    "adapterVersion": "physics-sharing-batch-adapter-v1",
    "profileId": PHYSICS_SHARING_KIND,
    "nativeRuntime": {
        "adapterVersion": "rigid-reset-adapter-v1",
        "moduleSha256": "9e870367cb9121aa22d22e05425e70bc95b5f43938d66679cef59934f416b5f1",
        "wasmSha256": "b15c901a88c1b97494cf12b2e9d71a4cd23cea3eacae8e0519767ed3eb954d4e",
    },
    "sceneProfile": "particle-physics-sharing-v1",
    "timestepHz": 120,
    "qualificationOnly": True,
}
PHYSICS_SHARING_RUNTIME_DIGEST = content_id(
    PHYSICS_SHARING_MANIFEST, "particle-resource.runtime", "particle-resource-runtime-v1")


# A realm host's work for a stretch of ticks, which a validator replays with the same host rule
# (webgpu-os/apps/the-virtual-realm/codec/RealmHostRule.js). The wire format has no floats, so every
# number is its shortest decimal text; units are Traveler-ticks.
REALM_HOST_KIND = "realm-host-batch-v1"
REALM_HOST_MANIFEST = {
    "adapterVersion": "realm-host-batch-adapter-v1",
    "profileId": REALM_HOST_KIND,
    "hostRule": "particle-realms.host-step.v1",
    "qualificationOnly": True,
}
REALM_HOST_RUNTIME_DIGEST = content_id(REALM_HOST_MANIFEST, "particle-resource.runtime", "particle-resource-runtime-v1")
REALM_HOST_TICK_RATES = (20, 30, 60, 64, 128, 300, 500, 800, 1000, 2000)
REALM_HOST_MAXIMUM_TICKS = 256
REALM_HOST_MAXIMUM_TRAVELERS = 4
REALM_HOST_DECIMAL = re.compile(r"-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:e[+-][0-9]+)?")


def realm_host_decimal(value, bound):
    require(type(value) is str and REALM_HOST_DECIMAL.fullmatch(value), "realm-host-number-invalid")
    number = float(value)
    require(math.isfinite(number) and abs(number) <= bound, "realm-host-number-range")
    return number


def realm_host_input(value):
    """Admit the host rule's replay of bounded Travelers and ticks; returns its Traveler-ticks."""
    exact(value, {"kind", "runtimeManifest", "realmId", "rate", "firstTick", "ticks", "travelers"})
    require(value["kind"] == REALM_HOST_KIND and canonical(value["runtimeManifest"]) == canonical(REALM_HOST_MANIFEST),
            "realm-host-runtime-invalid")
    require(type(value["realmId"]) is str and re.fullmatch(r"[A-Za-z0-9:_-]{1,128}", value["realmId"]), "realm-host-realm-invalid")
    require(type(value["rate"]) is int and value["rate"] in REALM_HOST_TICK_RATES, "realm-host-rate-unqualified")
    integer(value["firstTick"], 0, 2**32 - 1)
    ticks = integer(value["ticks"], 1, REALM_HOST_MAXIMUM_TICKS)
    travelers = value["travelers"]
    require(type(travelers) is list and 1 <= len(travelers) <= REALM_HOST_MAXIMUM_TRAVELERS, "realm-host-traveler-budget")
    ids = set()
    for traveler in travelers:
        exact(traveler, {"travelerId", "spawn", "inputs"})
        require(type(traveler["travelerId"]) is str and re.fullmatch(r"[A-Za-z0-9:_-]{1,128}", traveler["travelerId"])
                and traveler["travelerId"] not in ids, "realm-host-traveler-id")
        ids.add(traveler["travelerId"])
        spawn = exact(traveler["spawn"], {"position", "orientation", "linearVelocity"})
        for field, length, bound in (("position", 3, 1e6), ("orientation", 4, 1), ("linearVelocity", 3, 1000)):
            require(type(spawn[field]) is list and len(spawn[field]) == length, "realm-host-spawn-invalid")
            for item in spawn[field]:
                realm_host_decimal(item, bound)
        require(type(traveler["inputs"]) is list and len(traveler["inputs"]) == ticks, "realm-host-inputs-length")
        for tick_input in traveler["inputs"]:
            if tick_input is None:
                continue
            require(type(tick_input) is list and len(tick_input) == 4, "realm-host-input-invalid")
            realm_host_decimal(tick_input[0], 4); realm_host_decimal(tick_input[1], 2); realm_host_decimal(tick_input[2], 2)
            integer(tick_input[3], 0, 7)
    return ticks * len(travelers)


def realm_host_result(value, source, binding):
    """The replay's digests; agreeing replays by admitted validators are the verdict."""
    exact(value, {"kind", *binding, "ticks", "travelers", "posesDigest", "finalDigest"})
    require(value["kind"] == "realm-host-batch-result-v1", "realm-host-result-kind")
    require(integer(value["ticks"], 1, REALM_HOST_MAXIMUM_TICKS) == source["ticks"], "realm-host-result-ticks")
    require(integer(value["travelers"], 1, REALM_HOST_MAXIMUM_TRAVELERS) == len(source["travelers"]), "realm-host-result-travelers")
    digest_id(value["posesDigest"]); digest_id(value["finalDigest"])


def physics_sharing_input(value):
    """Admit a seed/ordered-shot replay, never an arbitrary reported workload."""
    exact(value, {"kind", "runtimeManifest", "arenaId", "seed", "ticks", "commands"})
    require(value["kind"] == PHYSICS_SHARING_KIND and canonical(value["runtimeManifest"]) == canonical(PHYSICS_SHARING_MANIFEST),
            "physics-sharing-runtime-invalid")
    require(type(value["arenaId"]) is str and re.fullmatch(r"[A-Za-z0-9:_-]{1,128}", value["arenaId"]),
            "physics-sharing-arena-invalid")
    integer(value["seed"], 0, 2**32 - 1)
    ticks = integer(value["ticks"], 1, 240)
    require(type(value["commands"]) is list and len(value["commands"]) <= 4, "physics-sharing-command-budget")
    ids, objects, previous_tick = set(), set(), 0
    for command in value["commands"]:
        exact(command, {"tick", "id", "objectId", "shot"})
        tick = integer(command["tick"], 1, ticks)
        require(tick >= previous_tick, "physics-sharing-command-order")
        previous_tick = tick
        for field in ("id", "objectId"):
            require(type(command[field]) is str and re.fullmatch(r"[A-Za-z0-9:_/-]{1,128}", command[field]),
                    "physics-sharing-command-id")
        require(command["id"] not in ids and command["objectId"] not in objects, "physics-sharing-command-duplicate")
        ids.add(command["id"]); objects.add(command["objectId"])
        shot = exact(command["shot"], {"kind", "mode", "speed", "spinRpm", "aimXMillionths", "aimYMillionths"})
        require(shot["kind"] in ("baseball", "test-sphere") and shot["mode"] in ("pitch", "roll"),
                "physics-sharing-shot-profile")
        integer(shot["speed"], 1, 60); integer(shot["spinRpm"], -6000, 6000)
        integer(shot["aimXMillionths"], -800000, 800000); integer(shot["aimYMillionths"], -800000, 800000)
    return ticks


def physics_sharing_result(value, source, binding):
    """Validate compact evidence shape; admitted replay verdicts remain a trust policy."""
    exact(value, {"kind", *binding, "tick", "stateDigest", "shapeDigest", "commandDigest", "stats"})
    require(value["kind"] == "physics-sharing-batch-result-v1", "physics-sharing-result-kind")
    integer(value["tick"], 1, 240)
    require(value["tick"] == source["ticks"], "physics-sharing-result-tick")
    for field in ("stateDigest", "shapeDigest", "commandDigest"):
        digest_id(value[field])
    expected_commands = content_id(source["commands"], "particle-physics-sharing.commands", PHYSICS_SHARING_KIND)
    require(value["commandDigest"] == expected_commands, "physics-sharing-result-commands")
    stats = exact(value["stats"], {"nativeSteps", "actors", "chunks", "brokenBonds", "contacts", "shots"})
    integer(stats["nativeSteps"], 1, 240)
    require(stats["nativeSteps"] == source["ticks"], "physics-sharing-result-steps")
    integer(stats["actors"], 0, 1028); integer(stats["chunks"], 0, 1024)
    integer(stats["brokenBonds"], 0, 1048576); integer(stats["contacts"], 0, 1048576)
    integer(stats["shots"], 0, 4)
    require(stats["shots"] == len(source["commands"]), "physics-sharing-result-shots")


def raw_hash(value):
    require(type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value), "chunk-hash-invalid")
    return value


def decoded_bytes(value, length=None):
    require(type(value) is str and len(value) <= 87384, "resource-bytes-invalid")
    try:
        result = base64.b64decode(value, validate=True)
    except (ValueError, binascii.Error) as error:
        from .contracts import SettlementError
        raise SettlementError("resource-base64-invalid") from error
    require(1 <= len(result) <= 65536 and base64.b64encode(result).decode("ascii") == value, "resource-bytes-invalid")
    if length is not None:
        require(len(result) == integer(length, 1, 65536), "resource-byte-length-mismatch")
    return result


def resource_input(payload, profile, native_policy):
    digest_id(payload["inputDigest"]); digest_id(payload["runtimeManifestDigest"])
    require(payload["inputDigest"] == content_id(payload["inputCanonical"], "particle-currency.workload", "particle-contribution-workload-v1"), "input-digest-invalid")
    require(payload["runtimeManifestDigest"] == profile["runtimeManifestDigest"], "resource-runtime-not-qualified", 403)
    require(type(payload["inputCanonical"]) is str and len(payload["inputCanonical"].encode("utf-8")) <= profile["maximumInputBytes"], "resource-input-too-large")
    kind = profile["workloadKind"]
    if kind == "blast-scalar-v1":
        require("checkpointDigest" in payload, "physics-checkpoint-required")
        value = validate_input({**payload, "workloadKind": kind, "mode": "batch"}, {**native_policy, "runtimeManifestDigest": profile["runtimeManifestDigest"], "maximumInputBytes": profile["maximumInputBytes"]})
        count = max(1, len(value["operations"]))
    else:
        value = parse_json(payload["inputCanonical"])
        require(type(value) is dict, "resource-input-record-required")
        require(canonical(value) == payload["inputCanonical"], "resource-input-not-canonical")
        require(value.get("kind") == kind, "resource-kind-mismatch")
        manifest = (PHYSICS_SHARING_MANIFEST if kind == PHYSICS_SHARING_KIND else REALM_HOST_MANIFEST if kind == REALM_HOST_KIND
                    else {"adapterVersion": "particle-resource-adapter-v1", "profileId": kind})
        require(value.get("runtimeManifest") == manifest and content_id(manifest, "particle-resource.runtime", "particle-resource-runtime-v1") == profile["runtimeManifestDigest"], "resource-manifest-mismatch")
        if kind == PHYSICS_SHARING_KIND:
            require(native_policy.get("hostingEnvironment", "production") == "qualification",
                    "physics-sharing-production-unqualified", 403)
            count = physics_sharing_input(value)
        elif kind == REALM_HOST_KIND:
            require(native_policy.get("hostingEnvironment", "production") == "qualification",
                    "realm-host-production-unqualified", 403)
            count = realm_host_input(value)
        elif kind == "cmp-chunk-sha256-v1":
            exact(value, {"kind", "runtimeManifest", "bytesBase64", "byteLength"})
            count = len(decoded_bytes(value["bytesBase64"], value["byteLength"]))
        elif kind == "net-verified-chunk-v1":
            exact(value, {"kind", "runtimeManifest", "deliveryId", "routeId", "routeEpoch", "sourcePeerId", "destinationPeerId", "destinationPassportId", "chunkId", "fragmentRoot", "byteLength", "offset", "length"})
            for key in ("deliveryId", "routeId", "sourcePeerId", "destinationPeerId"):
                identifier(value[key])
            units(value["routeEpoch"]); passport_id(value["destinationPassportId"])
            raw_hash(value["chunkId"]); raw_hash(value["fragmentRoot"])
            integer(value["byteLength"], 1, 65536); integer(value["offset"], 0, value["byteLength"] - 1)
            count = integer(value["length"], 1, value["byteLength"] - value["offset"])
            require(value["sourcePeerId"] != value["destinationPeerId"], "relay-distinct-endpoints-required")
        elif kind == "sto-merkle-lease-v1":
            from .lease_merkle import MAX_LEASE_BYTES
            exact(value, {"kind", "runtimeManifest", "leaseId", "merkleRoot", "byteLength", "retentionMs", "sourcePeerId"})
            identifier(value["leaseId"]); raw_hash(value["merkleRoot"]); identifier(value["sourcePeerId"])
            integer(value["byteLength"], 1, MAX_LEASE_BYTES); integer(value["retentionMs"], 1000, 86400000)
            count = value["byteLength"] * ((value["retentionMs"] + 999) // 1000)
        else:
            require(kind == "sto-retained-chunk-v1", "resource-workload-unsupported")
            exact(value, {"kind", "runtimeManifest", "leaseId", "chunkId", "bytesBase64", "byteLength", "retentionMs"})
            identifier(value["leaseId"]); raw_hash(value["chunkId"])
            data = decoded_bytes(value["bytesBase64"], value["byteLength"])
            require(hashlib.sha256(data).hexdigest() == value["chunkId"], "storage-input-hash-mismatch")
            integer(value["retentionMs"], 1000, 86400000)
            count = len(data) * ((value["retentionMs"] + 999) // 1000)
    require(count <= units(profile["maximumUnits"]) and str(count) == payload["units"], "resource-charge-units-mismatch")
    return value, count


def resource_result(payload, spec, limit, delivery_receipt=None):
    if spec["workloadKind"] == "blast-scalar-v1":
        return validate_result(payload, spec, limit)
    digest_id(payload["resultDigest"])
    require(payload["resultDigest"] == content_id(payload["resultCanonical"], "particle-currency.result", "particle-contribution-result-v1"), "result-digest-invalid")
    require(type(payload["resultCanonical"]) is str and len(payload["resultCanonical"].encode("utf-8")) <= limit, "resource-result-too-large")
    value = parse_json(payload["resultCanonical"])
    require(type(value) is dict, "resource-result-record-required")
    require(canonical(value) == payload["resultCanonical"], "resource-result-not-canonical")
    binding = {"jobId", "assignmentEpoch", "inputDigest", "runtimeManifestDigest"}
    require(all(value.get(key) == spec[key] for key in binding), "resource-result-binding")
    source = parse_json(spec["inputCanonical"])
    kind = spec["workloadKind"]
    if kind == PHYSICS_SHARING_KIND:
        physics_sharing_result(value, source, binding)
    elif kind == REALM_HOST_KIND:
        realm_host_result(value, source, binding)
    elif kind == "cmp-chunk-sha256-v1":
        exact(value, {"kind", *binding, "byteLength", "chunkId"})
        integer(value["byteLength"], 1, 65536)
        require(value["kind"] == "cmp-chunk-sha256-result-v1" and value["byteLength"] == source["byteLength"] and value["chunkId"] == hashlib.sha256(decoded_bytes(source["bytesBase64"])).hexdigest(), "compute-output-invalid")
    elif kind == "sto-merkle-lease-v1":
        exact(value, {"kind", *binding, "leaseId", "merkleRoot", "byteLength"})
        require(value["kind"] == "sto-merkle-lease-result-v1" and all(value[key] == source[key] for key in ("leaseId", "merkleRoot", "byteLength")), "storage-result-binding")
    elif kind == "net-verified-chunk-v1":
        exact(value, {"kind", *binding, "deliveryReceipt"})
        require(value["kind"] == "net-verified-chunk-result-v1" and delivery_receipt is not None and value["deliveryReceipt"] == delivery_receipt, "relay-endpoint-evidence-required")
    else:
        exact(value, {"kind", *binding, "leaseId", "chunkId", "byteLength"})
        integer(value["byteLength"], 1, 65536)
        require(value["kind"] == "sto-retained-chunk-result-v1" and all(value[key] == source[key] for key in ("leaseId", "chunkId", "byteLength")), "storage-result-binding")
    return value

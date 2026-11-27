# SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha
"""Persisted, funded physics ownership. Peer elections never issue these leases."""
from __future__ import annotations

import json
import math
import re
import secrets

from .migrations import Migration

from .contracts import canonical, content_id, digest_id, exact, integer, require, units
from .identity import fingerprint, key_id, public_key_hex, sign_hex, verify
from .contracts import signing_bytes

HOSTING_PLAN_FORMAT = "particle-physics-hosting-plan-v1"
HOSTING_MIGRATION = Migration(
    migration_id="0002_currency_hosting", description="Funded physics resource fencing and verified interval ownership",
    statements=(
        "CREATE TABLE currency_hosting_plans (id TEXT PRIMARY KEY, owner TEXT NOT NULL, body TEXT NOT NULL)",
        "CREATE TABLE currency_hosting_assignments (job_id TEXT PRIMARY KEY REFERENCES currency_jobs(id), plan_id TEXT NOT NULL REFERENCES currency_hosting_plans(id))",
        "CREATE TABLE currency_hosting_resources (resource_id TEXT PRIMARY KEY, session_id TEXT NOT NULL, owner TEXT NOT NULL, holder TEXT NOT NULL, fence INTEGER NOT NULL, lease_id TEXT NOT NULL, job_id TEXT NOT NULL UNIQUE REFERENCES currency_jobs(id), tick_start INTEGER NOT NULL, tick_end INTEGER NOT NULL, active INTEGER NOT NULL CHECK(active IN (0,1)), target TEXT NOT NULL)",
        "CREATE TABLE currency_hosting_entities (session_id TEXT NOT NULL, entity_id TEXT NOT NULL, resource_id TEXT NOT NULL REFERENCES currency_hosting_resources(resource_id), PRIMARY KEY(session_id,entity_id))",
        "CREATE TABLE currency_hosting_intervals (job_id TEXT PRIMARY KEY REFERENCES currency_jobs(id), session_id TEXT NOT NULL, resource_id TEXT NOT NULL, tick_start INTEGER NOT NULL, tick_end INTEGER NOT NULL, closed INTEGER NOT NULL DEFAULT 0 CHECK(closed IN (0,1)))",
        "CREATE TABLE currency_hosting_events (session_id TEXT NOT NULL, event_id TEXT NOT NULL, job_id TEXT NOT NULL REFERENCES currency_jobs(id), result_digest TEXT NOT NULL, PRIMARY KEY(session_id,event_id))",
    ),
)


def host_region(value):
    """Coarse owner-chosen hosting region, such as "europe-west"."""
    require(type(value) is str and re.fullmatch(r"[a-z][a-z0-9-]{1,31}", value), "hosting-region-invalid")
    return value


def host_selection(payload):
    """A game's own host preferences: a region and the round trips it measured to candidate hosts."""
    region = payload.get("region")
    if region is not None:
        host_region(region)
    latencies = None
    if "hostLatencies" in payload:
        require(type(payload["hostLatencies"]) is list and 1 <= len(payload["hostLatencies"]) <= 32, "host-latencies-invalid")
        latencies = {}
        for item in payload["hostLatencies"]:
            exact(item, {"passportId", "rttMs"})
            require(type(item["passportId"]) is str and re.fullmatch(r"prid:v1:user:[0-9a-f]{64}", item["passportId"]) and item["passportId"] not in latencies, "host-latencies-invalid")
            latencies[item["passportId"]] = integer(item["rttMs"], 0, 60000)
    return {"region": region, "latencies": latencies}


def realm_id(value, kind=None):
    require(type(value) is str and re.fullmatch(r"prid:v1:[a-z-]+:[0-9a-f]{64}", value), "hosting-realm-id-invalid")
    require(kind is None or value.startswith("prid:v1:" + kind + ":"), "hosting-realm-type-invalid")
    return value


def _vector(value, length, name):
    require(type(value) is list and len(value) == length and all(type(n) in (int, float) and math.isfinite(n) and abs(n) <= 1e12 for n in value), name + "-invalid")


def validate_checkpoint(cp):
    exact(cp, {"format", "policy", "solverInternalsPreserved", "runtimeDigest", "workloadId", "tick", "epoch", "fixedDt", "gravity", "material", "bodies"})
    require(cp["format"] == "particle-rigid-reset-v1" and cp["policy"] == "explicit-reset" and cp["solverInternalsPreserved"] is False, "checkpoint-profile-invalid")
    realm_id(cp["workloadId"]); digest_id(cp["runtimeDigest"])
    integer(cp["tick"]); integer(cp["epoch"], 1)
    require(type(cp["fixedDt"]) in (int, float) and 0 < cp["fixedDt"] <= .1, "checkpoint-timestep-invalid")
    _vector(cp["gravity"], 3, "gravity")
    exact(cp["material"], {"staticFriction", "dynamicFriction", "restitution"})
    require(all(type(x) in (int, float) and 0 < x <= 100 for x in cp["material"].values()) and cp["material"]["restitution"] <= 1, "checkpoint-material-invalid")
    require(type(cp["bodies"]) is list and 1 <= len(cp["bodies"]) <= 128, "checkpoint-bodies-invalid")
    ids = set()
    for body in cp["bodies"]:
        exact(body, {"entityId", "simMode", "position", "rotation", "linearVelocity", "angularVelocity", "mass", "density", "linearDamping", "angularDamping", "collider", "sleeping"})
        require(type(body["entityId"]) is str and 0 < len(body["entityId"]) <= 256 and body["entityId"] not in ids, "checkpoint-entity-invalid")
        ids.add(body["entityId"])
        require(body["simMode"] in ("static", "dynamic", "kinematic") and type(body["sleeping"]) is bool, "checkpoint-body-mode-invalid")
        for field in ("position", "linearVelocity", "angularVelocity"):
            _vector(body[field], 3, field)
        require(not body["sleeping"] or all(n == 0 for n in body["linearVelocity"] + body["angularVelocity"]), "checkpoint-sleeping-velocity-invalid")
        _vector(body["rotation"], 4, "rotation")
        require(abs(math.sqrt(sum(x*x for x in body["rotation"])) - 1) <= .0001, "checkpoint-rotation-invalid")
        for field in ("mass", "density", "linearDamping", "angularDamping"):
            require(type(body[field]) in (int, float) and math.isfinite(body[field]) and 0 <= body[field] <= 1e12, "checkpoint-body-setting-invalid")
        require(body["mass"] > 0 and body["density"] > 0 and body["linearDamping"] <= 1e6 and body["angularDamping"] <= 1e6, "checkpoint-body-setting-invalid")
        collider = body["collider"]
        require(type(collider) is dict and collider.get("shape") in ("box", "sphere", "capsule"), "checkpoint-collider-invalid")
        if collider["shape"] == "box":
            exact(collider, {"shape", "halfExtents"}); _vector(collider["halfExtents"], 3, "extents")
            require(all(0 < x <= 1e6 for x in collider["halfExtents"]), "checkpoint-extents-invalid")
        else:
            exact(collider, {"shape", "radius"} | ({"halfHeight"} if collider["shape"] == "capsule" else set()))
            require(type(collider["radius"]) in (int, float) and 0 < collider["radius"] <= 1e6, "checkpoint-radius-invalid")
            if collider["shape"] == "capsule":
                require(type(collider["halfHeight"]) in (int, float) and 0 <= collider["halfHeight"] <= 1e6, "checkpoint-height-invalid")
    return cp


def validate_hosting_input(payload, policy):
    from .workload import finite_json
    # The installed native profile has only same-machine/process evidence. A
    # shape-valid digest or a configuration toggle cannot certify production.
    require(policy.get("hostingEnvironment", "production") == "qualification", "hosting-production-not-qualified", 403)
    require(payload["workloadKind"] == "rigid-reset-v1" and payload["mode"] in ("session", "islands", "regions"), "live-workload-invalid")
    require(payload["inputDigest"] == content_id(payload["inputCanonical"], "particle-currency.workload", "particle-contribution-workload-v1"), "input-digest-invalid")
    value = finite_json(payload["inputCanonical"], policy["maximumInputBytes"])
    exact(value, {"kind", "runtimeManifest", "realmId", "branchId", "checkpoint", "inputs"})
    require(value["kind"] == "rigid-reset-v1", "live-workload-kind-invalid")
    realm_id(value["realmId"], "realm"); realm_id(value["branchId"], "branch")
    manifest = exact(value["runtimeManifest"], {"moduleSha256", "wasmSha256", "adapterVersion"})
    require(manifest["adapterVersion"] == "rigid-reset-adapter-v1", "rigid-adapter-version-invalid")
    require(all(type(manifest[k]) is str and re.fullmatch(r"[0-9a-f]{64}", manifest[k]) for k in ("moduleSha256", "wasmSha256")), "rigid-runtime-hash-invalid")
    runtime_digest = content_id(manifest, "particle.contribution.physics", "particle-physics-contribution-v1")
    require(runtime_digest == payload["runtimeManifestDigest"], "rigid-runtime-digest-invalid")
    profile = policy.get("hostingProfiles", {}).get(runtime_digest)
    require(profile is not None and payload["mode"] in profile["modes"], "hosting-profile-not-qualified", 403)
    cp = validate_checkpoint(value["checkpoint"])
    require(cp["runtimeDigest"] == runtime_digest, "checkpoint-runtime-invalid")
    start, end = units(payload["tickStart"], allow_zero=True), units(payload["tickEnd"])
    integer(start); integer(end)
    require(cp["tick"] == start and 0 < end - start <= profile["maximumTicks"], "hosting-tick-budget-invalid")
    inputs = value["inputs"]
    require(type(inputs) is list and len(inputs) == end - start, "hosting-input-log-incomplete")
    known = {body["entityId"]: body for body in cp["bodies"]}
    command_count = 0
    for index, frame in enumerate(inputs):
        exact(frame, {"tick", "commands"})
        require(frame["tick"] == start + index + 1 and type(frame["commands"]) is list and len(frame["commands"]) <= 2048, "hosting-input-order-invalid")
        command_count += len(frame["commands"])
        require(command_count <= 1024, "hosting-input-budget-invalid")
        for command in frame["commands"]:
            require(type(command) is dict and command.get("entityId") in known, "hosting-input-entity-invalid")
            if command.get("kind") == "impulse":
                exact(command, {"kind", "entityId", "value"}); _vector(command["value"], 3, "impulse")
                require(known[command["entityId"]]["simMode"] == "dynamic" and all(abs(v) <= 1e8 for v in command["value"]), "hosting-impulse-invalid")
            else:
                exact(command, {"kind", "entityId", "position", "rotation"})
                require(command["kind"] == "kinematic-pose", "hosting-input-not-supported")
                _vector(command["position"], 3, "position"); _vector(command["rotation"], 4, "rotation")
                require(known[command["entityId"]]["simMode"] == "kinematic" and abs(math.sqrt(sum(v*v for v in command["rotation"])) - 1) <= .0001, "hosting-kinematic-input-invalid")
    return value


def validate_hosting_result(payload, spec, limit):
    from .workload import finite_json
    require(payload["resultDigest"] == content_id(payload["resultCanonical"], "particle-currency.result", "particle-contribution-result-v1"), "result-digest-invalid")
    value = finite_json(payload["resultCanonical"], limit)
    exact(value, {"kind", "jobId", "assignmentEpoch", "inputDigest", "runtimeManifestDigest", "checkpointDigest", "tickStart", "tickEnd", "finalSnapshot"})
    require(value["kind"] == "rigid-reset-result-v1" and all(value[k] == spec[k] for k in ("jobId", "assignmentEpoch", "inputDigest", "runtimeManifestDigest", "checkpointDigest", "tickStart", "tickEnd")), "rigid-result-binding-invalid")
    cp = validate_checkpoint(value["finalSnapshot"])
    original = finite_json(spec["inputCanonical"], limit)["checkpoint"]
    require(cp["tick"] == units(spec["tickEnd"]) and cp["epoch"] == original["epoch"]
            and cp["workloadId"] == original["workloadId"] and cp["runtimeDigest"] == original["runtimeDigest"], "rigid-result-checkpoint-invalid")
    require({b["entityId"] for b in cp["bodies"]} == {b["entityId"] for b in original["bodies"]}, "rigid-result-entity-set-changed")
    return value


def validate_disjoint_targets(workloads):
    """Reject possible cross-owner contact; uncertainty requires one merged owner.

    These conservative placement bounds are an admission check, not a solver
    proof. The native coordinator also rechecks interaction before every step.
    Distinct Realm branches are independent simulation spaces.
    """
    bounds = []
    for target_index, workload in enumerate(workloads):
        cp = workload["checkpoint"]
        duration = len(workload["inputs"]) * cp["fixedDt"]
        gravity = math.sqrt(sum(x*x for x in cp["gravity"]))
        for body in cp["bodies"]:
            collider = body["collider"]
            radius = (math.sqrt(sum(x*x for x in collider["halfExtents"])) if collider["shape"] == "box"
                      else collider["radius"] + collider.get("halfHeight", 0))
            travel = 0.0
            if body["simMode"] != "static":
                travel = math.sqrt(sum(x*x for x in body["linearVelocity"])) * duration + .5 * gravity * duration * duration
                for frame in workload["inputs"]:
                    for command in frame["commands"]:
                        if command["entityId"] != body["entityId"]:
                            continue
                        if command["kind"] == "kinematic-pose":
                            travel = max(travel, math.dist(body["position"], command["position"]))
                        else:
                            require(body["mass"] > 0, "dynamic-body-mass-required")
                            travel += math.sqrt(sum(x*x for x in command["value"])) / body["mass"] * duration
            bounds.append((target_index, workload["realmId"], workload["branchId"], body["position"], radius + travel + .05))
    for index, a in enumerate(bounds):
        for b in bounds[index + 1:]:
            if a[0] == b[0] or a[1:3] != b[1:3]:
                continue
            require(math.dist(a[3], b[3]) > a[4] + b[4], "hosting-interaction-requires-merge", 409)


# Live realm hosting (realm-host-live-v1): a wallet host runs a realm region over Realm Link for an
# interval of realm ticks, with its Travelers' inputs recorded as they come instead of fixed when the job is
# funded. The host commits each window of REALM_LIVE_WINDOW_TICKS ticks: for every Traveler it stepped, the
# digests of that Traveler's replayable batch and of the poses the host sent. The service draws the windows
# it checks when it issues the lease, and the host learns of a check only once it has committed that window.
# For each check the host hands over one Traveler's batch, which must match its commitment and the inputs
# that Traveler signed. Validators replay those batches with the host rule (realm-host-batch-v1,
# webgpu-os/apps/the-virtual-realm/codec/RealmHostRule.js) and must reach the committed poses.
REALM_LIVE_KIND = "realm-host-live-v1"
REALM_LIVE_MANIFEST = {
    "adapterVersion": "realm-host-live-adapter-v1",
    "profileId": REALM_LIVE_KIND,
    "hostRule": "particle-realms.host-step.v1",
    "qualificationOnly": True,
}
REALM_LIVE_RUNTIME_DIGEST = content_id(REALM_LIVE_MANIFEST, "particle-resource.runtime", "particle-resource-runtime-v1")
# A window is at most the ticks one checked batch replays (realm-host-batch-v1).
REALM_LIVE_WINDOW_TICKS = 256
# An interval is at most 4,096 windows: about 2.3 hours at 128 Hz.
REALM_LIVE_MAXIMUM_TICKS = 4096 * REALM_LIVE_WINDOW_TICKS
REALM_LIVE_MAXIMUM_ENTRIES = 64
REALM_LIVE_ANSWER_MS = 30000
REALM_INPUT_WINDOW_FORMAT = "realm-input-window-v1"
REALM_LIVE_COMMITMENTS_FORMAT = "realm-host-live-commitments-v1"
REALM_LIVE_CHECK_FORMAT = "realm-host-live-check-v1"
REALM_LIVE_RESULT_KIND = "realm-host-live-result-v1"
REALM_LIVE_MIGRATION = Migration(
    migration_id="0010_realm_host_windows", description="Live realm hosting window commitments and their random checks",
    statements=(
        "CREATE TABLE currency_realm_windows (job_id TEXT NOT NULL REFERENCES currency_jobs(id), idx INTEGER NOT NULL, body TEXT NOT NULL, PRIMARY KEY(job_id,idx))",
        "CREATE TABLE currency_realm_checks (id TEXT PRIMARY KEY, job_id TEXT NOT NULL REFERENCES currency_jobs(id), idx INTEGER NOT NULL, body TEXT NOT NULL, answer TEXT)",
        "CREATE TABLE currency_realm_schedules (job_id TEXT PRIMARY KEY REFERENCES currency_jobs(id), windows TEXT NOT NULL, owed INTEGER NOT NULL DEFAULT 0)",
    ),
)


def realm_window_checks(count):
    """How many of an interval's `count` windows the service checks: one in eight, from 2 to 12."""
    return min(count, max(2, min(12, count // 8)))


def realm_check_schedule(first, end):
    """One unpredictable window inside each check's own slice of the interval's windows [first, end)."""
    count = end - first
    checks = realm_window_checks(count)
    bounds = [first + stage * count // checks for stage in range(checks + 1)]
    return [low + secrets.randbelow(high - low) for low, high in zip(bounds, bounds[1:])]


def validate_realm_live_input(payload, policy):
    from .resource_work import REALM_HOST_TICK_RATES
    from .workload import finite_json
    require(policy.get("hostingEnvironment", "production") == "qualification", "hosting-production-not-qualified", 403)
    require(payload["workloadKind"] == REALM_LIVE_KIND and payload["mode"] == "regions", "live-workload-invalid")
    require(payload["inputDigest"] == content_id(payload["inputCanonical"], "particle-currency.workload", "particle-contribution-workload-v1"), "input-digest-invalid")
    # A live realm has no checkpoint to carry: its input is its start.
    require(payload["checkpointDigest"] == payload["inputDigest"], "realm-live-start-unbound")
    require(payload["runtimeManifestDigest"] == REALM_LIVE_RUNTIME_DIGEST, "realm-live-runtime-digest-invalid")
    profile = policy.get("hostingProfiles", {}).get(REALM_LIVE_RUNTIME_DIGEST)
    require(profile is not None and "regions" in profile["modes"], "hosting-profile-not-qualified", 403)
    value = finite_json(payload["inputCanonical"], policy["maximumInputBytes"])
    exact(value, {"kind", "runtimeManifest", "realmId", "branchId", "regionId", "realm", "ownerPassportId", "rate", "windowTicks"})
    require(value["kind"] == REALM_LIVE_KIND and canonical(value["runtimeManifest"]) == canonical(REALM_LIVE_MANIFEST), "realm-live-runtime-invalid")
    realm_id(value["realmId"], "realm"); realm_id(value["branchId"], "branch"); realm_id(value["regionId"], "object")
    require(type(value["realm"]) is str and re.fullmatch(r"[a-z0-9][a-z0-9-]{0,31}", value["realm"]), "realm-live-name-invalid")
    require(type(value["ownerPassportId"]) is str and re.fullmatch(r"prid:v1:user:[0-9a-f]{64}", value["ownerPassportId"]), "realm-live-owner-invalid")
    require(type(value["rate"]) is int and value["rate"] in REALM_HOST_TICK_RATES, "realm-host-rate-unqualified")
    require(value["windowTicks"] == REALM_LIVE_WINDOW_TICKS, "realm-live-window-invalid")
    start, end = units(payload["tickStart"], allow_zero=True), units(payload["tickEnd"])
    require(start % REALM_LIVE_WINDOW_TICKS == 0 and end % REALM_LIVE_WINDOW_TICKS == 0
            and 0 < end - start <= profile["maximumTicks"], "realm-live-interval-invalid")
    return value


def live_resource_id(spec):
    """The resource a live job holds: a rigid checkpoint's workload, or a realm's region."""
    value = json.loads(spec["inputCanonical"])
    return value["regionId"] if spec["workloadKind"] == REALM_LIVE_KIND else value["checkpoint"]["workloadId"]


def realm_plan_requested(db, payload):
    """Whether a plan's targets are live realm regions; a plan never mixes them with rigid bodies."""
    kinds = set()
    for target in payload["targets"] if type(payload["targets"]) is list else ():
        job_id = target.get("jobId") if type(target) is dict else None
        row = db.execute("SELECT spec FROM currency_jobs WHERE id=?", (job_id,)).fetchone() if type(job_id) is str else None
        kinds.add(json.loads(row[0])["job"]["workloadKind"] if row else None)
    require(REALM_LIVE_KIND not in kinds or kinds == {REALM_LIVE_KIND}, "hosting-plan-kinds-mixed")
    return kinds == {REALM_LIVE_KIND}


def realm_window_entry(entry, index, window):
    """One Traveler's part of a committed window: the ticks the host stepped it, and two digests."""
    exact(entry, {"travelerId", "firstTick", "ticks", "batchDigest", "posesDigest"})
    require(type(entry["travelerId"]) is str and re.fullmatch(r"[A-Za-z0-9:_-]{1,128}", entry["travelerId"]), "realm-window-traveler-invalid")
    first = integer(entry["firstTick"], index * window, (index + 1) * window - 1)
    integer(entry["ticks"], 1, (index + 1) * window - first)
    digest_id(entry["batchDigest"]); digest_id(entry["posesDigest"])
    return entry


def realm_window_inputs(value, ticks):
    """A Traveler's inputs over a stretch, in the realm host batch's wire form: [yaw, x, z, flags] or null."""
    from .resource_work import realm_host_decimal
    require(type(value) is list and len(value) == ticks, "realm-input-window-length")
    for item in value:
        if item is None:
            continue
        require(type(item) is list and len(item) == 4, "realm-input-window-input")
        realm_host_decimal(item[0], 4); realm_host_decimal(item[1], 2); realm_host_decimal(item[2], 2)
        integer(item[3], 0, 7)
    return value


def verify_realm_input_window(window, realm, traveler, first_tick, ticks):
    """The inputs a Traveler signed for a stretch covering a checked batch; raises unless the signature holds."""
    exact(window, {"statement", "publicKeyHex", "signatureHex"})
    statement = exact(window["statement"], {"format", "realm", "traveler", "firstTick", "ticks", "inputs"})
    require(statement["format"] == REALM_INPUT_WINDOW_FORMAT and statement["realm"] == realm and statement["traveler"] == traveler, "realm-input-window-binding")
    start = integer(statement["firstTick"], 0, 2**32 - 1)
    length = integer(statement["ticks"], 1, REALM_LIVE_WINDOW_TICKS)
    require(start <= first_tick and first_tick + ticks <= start + length, "realm-input-window-range")
    realm_window_inputs(statement["inputs"], length)
    verify(window["publicKeyHex"], window["signatureHex"], signing_bytes(statement, "realm-network.input-window", REALM_INPUT_WINDOW_FORMAT))
    return statement


class HostingAuthority:
    def __init__(self, service):
        self.service = service

    def reassign(self, db, row, terms, payload, reference, now):
        """Retry a failed interval from its issued start, retaining job and escrow.

        The payer signs canonical new-epoch bytes. Only the checkpoint epoch can
        change; native floating values never pass through a Python serializer.
        The old lease has already expired before this operation is permitted.
        """
        from .workload import finite_json
        exact(payload, {"jobId", "inputCanonical", "checkpointCanonical", "checkpointDigest"})
        old_spec = json.loads(row["spec"])["job"]
        spec = terms["job"]
        limit = self.service.config.policy["maximumInputBytes"]
        old_input = finite_json(old_spec["inputCanonical"], limit)
        candidate = finite_json(payload["inputCanonical"], limit)
        cp = validate_checkpoint(finite_json(payload["checkpointCanonical"], limit))
        resource = db.execute("SELECT * FROM currency_hosting_resources WHERE job_id=? AND active=1", (row["id"],)).fetchone()
        require(resource is not None and resource["holder"] == row["worker"], "hosting-reassignment-authority-missing", 409)
        previous_target = json.loads(resource["target"])
        old_lease = previous_target["lease"]
        require(now >= old_lease["expiresAt"], "hosting-old-lease-still-active", 409)
        expected = {**old_input, "checkpoint": {**old_input["checkpoint"], "epoch": resource["fence"] + 1}}
        require(candidate == expected and cp == candidate["checkpoint"], "hosting-reassignment-input-changed", 409)
        digest_id(payload["checkpointDigest"])
        spec.update({"inputCanonical": payload["inputCanonical"], "inputDigest": content_id(payload["inputCanonical"], "particle-currency.workload", "particle-contribution-workload-v1"), "checkpointDigest": payload["checkpointDigest"]})
        validate_hosting_input(spec, self.service.config.policy)
        key = self.service.config.private_key
        lease = {k: v for k, v in old_lease.items() if k not in ("leaseId", "signatureHex")}
        lease.update({"holderId": spec["workerPassportId"], "fencingToken": cp["epoch"], "issuedAt": now,
                      "notBefore": now, "expiresAt": min(spec["deadline"], now + 300000), "renewalOf": old_lease["leaseId"]})
        lease_id = content_id(lease, "realm-network.authority", lease["format"])
        lease = {**lease, "leaseId": lease_id, "signatureHex": sign_hex(key, signing_bytes(lease, "realm-network.authority.signature", lease["format"]))}
        target = {**previous_target, "lease": lease, "checkpointCanonical": payload["checkpointCanonical"], "checkpointDigest": payload["checkpointDigest"]}
        body = {"format": HOSTING_PLAN_FORMAT, "planId": reference, "mode": spec["mode"], "issuedAt": now, "expiresAt": lease["expiresAt"],
                "sources": [{"resourceId": resource["resource_id"], "leaseId": resource["lease_id"], "fencingToken": resource["fence"], "tick": cp["tick"]}], "targets": [target]}
        signed = {"body": body, "signerPublicKeyHex": public_key_hex(key), "signatureHex": sign_hex(key, signing_bytes(body, "particle.contribution.hosting-plan", HOSTING_PLAN_FORMAT))}
        db.execute("INSERT INTO currency_hosting_plans VALUES (?,?,?)", (reference, row["owner"], canonical(signed)))
        db.execute("UPDATE currency_hosting_assignments SET plan_id=? WHERE job_id=?", (reference, row["id"]))
        db.execute("UPDATE currency_hosting_resources SET holder=?,fence=?,lease_id=?,target=? WHERE resource_id=?", (spec["workerPassportId"], cp["epoch"], lease_id, canonical(target), resource["resource_id"]))
        return signed

    def _leased_job(self, db, payload, identity):
        row, terms = self.service._job(db, payload, identity)
        spec = terms["job"]
        require(not terms.get("resourceClassId") and spec["mode"] != "batch" and "acceptBy" in spec, "hosting-lease-not-offered", 409)
        require(identity["passportId"] == row["worker"], "worker-required", 403)
        require(payload["assignmentEpoch"] == spec["assignmentEpoch"], "assignment-binding-invalid", 409)
        return row, terms, spec

    def accept(self, db, payload, identity, reference, now):
        """The chosen host takes the lease; only then can the game start the session."""
        exact(payload, {"jobId", "assignmentEpoch"})
        row, terms, spec = self._leased_job(db, payload, identity)
        if spec.get("acceptedAt") is not None:
            return {"jobId": row["id"], "state": "accepted", "acceptedAt": spec["acceptedAt"]}
        require(row["state"] == "funded" and now < spec["acceptBy"], "hosting-lease-expired", 409)
        spec["acceptedAt"] = now
        db.execute("UPDATE currency_jobs SET refund_at=?,spec=? WHERE id=?", (spec["refundAt"], canonical(terms), row["id"]))
        return {"jobId": row["id"], "state": "accepted", "acceptedAt": now}

    def decline(self, db, payload, identity, reference, now):
        """A host that cannot serve the session hands the funds back before it starts."""
        from .resources import DECLINE_REASONS
        exact(payload, {"jobId", "assignmentEpoch", "reason"})
        row, terms, spec = self._leased_job(db, payload, identity)
        require(payload["reason"] in DECLINE_REASONS, "hosting-decline-reason")
        if row["state"] == "refunded" and spec.get("declined"):
            return {"jobId": row["id"], "state": "refunded", "reason": spec["declined"]["reason"]}
        require(row["state"] == "funded" and row["result"] is None, "hosting-decline-closed", 409)
        # A session already started keeps its lease; it finishes, lapses or is reassigned.
        require(db.execute("SELECT 1 FROM currency_hosting_assignments WHERE job_id=?", (row["id"],)).fetchone() is None, "hosting-session-started", 409)
        spec["declined"] = {"reason": payload["reason"], "at": now}
        db.execute("UPDATE currency_jobs SET refund_at=?,spec=? WHERE id=?", (now, canonical(terms), row["id"]))
        self.service.resources._release_unworked(db, row["id"])
        refund = self.service._refund_job(db, db.execute("SELECT * FROM currency_jobs WHERE id=?", (row["id"],)).fetchone(), now)
        return {"jobId": row["id"], "state": "refunded", "reason": payload["reason"], "receipt": refund["receipt"]}

    def hosts(self, db, payload, identity, reference, now):
        """Consenting live hosts a game can measure before it asks for a quote."""
        exact(payload, {"mode"})
        require(payload["mode"] in self.service.config.policy["modes"] and payload["mode"] != "batch", "hosting-mode-invalid")
        hosts = []
        for owner, item in sorted(self.service.operators.items()):
            if owner == identity["passportId"] or "worker" not in item["roles"] or not item["qualified"]:
                continue
            row = db.execute("SELECT h.body FROM currency_heartbeats h JOIN currency_identities i ON i.passport_id=h.passport_id WHERE h.passport_id=? AND h.expires_at>? AND i.revoked=0", (owner, now)).fetchone()
            body = json.loads(row[0]) if row else None
            if body is None or payload["mode"] not in body["modes"] or "rigid-reset-v1" not in body["workloadKinds"]:
                continue
            hosts.append({"passportId": owner, "region": body.get("region"), "pressure": (body.get("capabilities") or {}).get("pressure", "unknown"),
                          "transportPeerId": body.get("transportPeerId")})
            if len(hosts) == 64:
                break
        return {"mode": payload["mode"], "hosts": hosts}

    def dispatch(self, db, payload, identity, reference, now, action):
        if action == "hosting.commit":
            return self.realm_commit(db, payload, identity, reference, now)
        if action == "hosting.window":
            return self.realm_answer(db, payload, identity, reference, now)
        if action == "hosting.status":
            exact(payload, {"sessionId"})
            rows = db.execute("SELECT target,active FROM currency_hosting_resources WHERE session_id=? AND (owner=? OR holder=?)", (payload["sessionId"], identity["passportId"], identity["passportId"])).fetchall()
            return {"resources": [{"target": json.loads(row["target"]), "active": bool(row["active"])} for row in rows]}
        require(action == "hosting.plan", "hosting-action-invalid")
        return self.plan(db, payload, identity, reference, now)

    def plan(self, db, payload, identity, reference, now):
        from .workload import finite_json
        exact(payload, {"sessionId", "mode", "sources", "targets"})
        if realm_plan_requested(db, payload):
            return self.realm_plan(db, payload, identity, reference, now)
        require(payload["mode"] in ("session", "islands", "regions"), "hosting-mode-invalid")
        require(type(payload["sources"]) is list and len(payload["sources"]) <= 64 and type(payload["targets"]) is list and 1 <= len(payload["targets"]) <= 64, "hosting-plan-size-invalid")
        owner = identity["passportId"]
        source_rows, source_entities, source_settings, seen_sources = [], {}, {}, set()
        common_tick = None
        for source in payload["sources"]:
            exact(source, {"resourceId", "leaseId", "fencingToken", "tick"})
            require(source["resourceId"] not in seen_sources, "hosting-duplicate-source")
            seen_sources.add(source["resourceId"])
            row = db.execute("SELECT * FROM currency_hosting_resources WHERE resource_id=?", (source["resourceId"],)).fetchone()
            require(row is not None and row["active"] and row["owner"] == owner and row["session_id"] == payload["sessionId"], "hosting-source-not-owned", 403)
            require(row["lease_id"] == source["leaseId"] and row["fence"] == source["fencingToken"] and row["tick_end"] == source["tick"], "hosting-source-stale", 409)
            job = db.execute("SELECT * FROM currency_jobs WHERE id=?", (row["job_id"],)).fetchone()
            require(job["state"] == "settled", "hosting-source-not-verified", 409)
            result = finite_json(json.loads(job["result"])["resultCanonical"], self.service.config.policy["maximumInputBytes"])
            cp = validate_checkpoint(result["finalSnapshot"])
            source_input = finite_json(json.loads(job["spec"])["job"]["inputCanonical"], self.service.config.policy["maximumInputBytes"])
            require(cp["tick"] == source["tick"], "hosting-source-checkpoint-mismatch", 409)
            if common_tick is None:
                common_tick = source["tick"]
            require(common_tick == source["tick"], "hosting-merge-ticks-differ")
            for body in cp["bodies"]:
                require(body["entityId"] not in source_entities, "hosting-source-entity-duplicate")
                source_entities[body["entityId"]] = body
                source_settings[body["entityId"]] = {"realmId": source_input["realmId"], "branchId": source_input["branchId"],
                    **{key: cp[key] for key in ("runtimeDigest", "fixedDt", "gravity", "material")}}
            source_rows.append(row)
        targets, target_ids, target_entities, target_workloads = [], set(), set(), []
        expires = now + 300000
        key = self.service.config.private_key
        pub = public_key_hex(key)
        for target in payload["targets"]:
            exact(target, {"resourceId", "jobId", "checkpointCanonical", "checkpointDigest"})
            realm_id(target["resourceId"]); digest_id(target["jobId"]); digest_id(target["checkpointDigest"])
            require(target["resourceId"] not in target_ids, "hosting-duplicate-target")
            target_ids.add(target["resourceId"])
            job, terms = self.service._job(db, {"jobId": target["jobId"]}, identity)
            spec = terms["job"]
            require(job["owner"] == owner and job["state"] == "funded" and now < job["deadline"], "hosting-target-not-funded", 409)
            require("acceptBy" not in spec or spec.get("acceptedAt") is not None, "hosting-lease-not-accepted", 409)
            require(spec["mode"] == payload["mode"] and spec["sessionId"] == payload["sessionId"], "hosting-job-context-mismatch")
            workload = validate_hosting_input(spec, self.service.config.policy)
            target_workloads.append(workload)
            cp = validate_checkpoint(finite_json(target["checkpointCanonical"], self.service.config.policy["maximumInputBytes"]))
            require(cp == workload["checkpoint"] and cp["workloadId"] == target["resourceId"] and target["checkpointDigest"] == spec["checkpointDigest"], "hosting-checkpoint-unbound")
            prior = db.execute("SELECT * FROM currency_hosting_resources WHERE resource_id=?", (target["resourceId"],)).fetchone()
            require(prior is None or (prior["owner"] == owner and (not prior["active"] or prior["resource_id"] in seen_sources)), "hosting-target-busy", 409)
            fence = (prior["fence"] if prior else 0) + 1
            require(cp["epoch"] == fence, "hosting-checkpoint-fence-invalid", 409)
            if common_tick is not None:
                require(cp["tick"] == common_tick, "hosting-target-tick-mismatch")
            for body in cp["bodies"]:
                entity = body["entityId"]
                require(entity not in target_entities, "hosting-duplicate-target-entity")
                target_entities.add(entity)
                occupied = db.execute("SELECT resource_id FROM currency_hosting_entities WHERE session_id=? AND entity_id=?", (payload["sessionId"], entity)).fetchone()
                require(occupied is None or occupied[0] in seen_sources, "hosting-entity-already-owned", 409)
                if source_rows:
                    require(source_entities.get(entity) == body, "hosting-reset-body-discontinuous", 409)
                    require(source_settings.get(entity) == {"realmId": workload["realmId"], "branchId": workload["branchId"],
                        **{key: cp[key] for key in ("runtimeDigest", "fixedDt", "gravity", "material")}}, "hosting-reset-settings-discontinuous", 409)
            start, end = int(spec["tickStart"]), int(spec["tickEnd"])
            overlap = db.execute("SELECT 1 FROM currency_hosting_intervals WHERE session_id=? AND resource_id=? AND tick_start<? AND tick_end>?", (payload["sessionId"], target["resourceId"], end, start)).fetchone()
            require(overlap is None, "hosting-interval-already-assigned", 409)
            lease = {"format": "realm-authority-lease-v1", "realmId": workload["realmId"], "branchId": workload["branchId"],
                     "resourceId": target["resourceId"], "policy": "host", "holderId": job["worker"], "issuerId": key_id(pub, "realm"),
                     "actions": ["physics.step"], "fencingToken": fence, "issuedAt": now, "notBefore": now,
                     "expiresAt": min(job["deadline"], now + 300000), "renewalOf": prior["lease_id"] if prior else None,
                     "delegationGrantId": None, "fallback": None, "signer": {"publicKeyHex": pub, "fingerprint": fingerprint(pub)}}
            lease_id = content_id(lease, "realm-network.authority", lease["format"])
            lease_sig = sign_hex(key, signing_bytes(lease, "realm-network.authority.signature", lease["format"]))
            lease = {**lease, "leaseId": lease_id, "signatureHex": lease_sig}
            targets.append({**target, "lease": lease, "tickStart": start, "tickEnd": end})
            expires = min(expires, lease["expiresAt"])
        if source_rows:
            require(set(source_entities) == target_entities, "hosting-merge-entity-loss")
        retained = db.execute("SELECT r.resource_id,j.spec,j.state,j.result FROM currency_hosting_resources r JOIN currency_jobs j ON j.id=r.job_id WHERE r.session_id=? AND r.active=1", (payload["sessionId"],)).fetchall()
        retained_count = 0
        for resource in retained:
            if resource["resource_id"] in seen_sources:
                continue
            retained_count += 1
            old_workload = finite_json(json.loads(resource["spec"])["job"]["inputCanonical"], self.service.config.policy["maximumInputBytes"])
            if resource["state"] == "settled":
                old_workload["checkpoint"] = finite_json(json.loads(resource["result"])["resultCanonical"], self.service.config.policy["maximumInputBytes"])["finalSnapshot"]
                old_workload["inputs"] = []
            target_workloads.append(old_workload)
        if payload["mode"] == "session":
            require(len(targets) + retained_count == 1, "whole-session-requires-one-owner")
        validate_disjoint_targets(target_workloads)
        # All source closures precede replacement insertion in this same writer transaction.
        for source in source_rows:
            db.execute("UPDATE currency_hosting_resources SET active=0 WHERE resource_id=?", (source["resource_id"],))
            db.execute("DELETE FROM currency_hosting_entities WHERE resource_id=?", (source["resource_id"],))
            db.execute("UPDATE currency_hosting_intervals SET closed=1 WHERE job_id=?", (source["job_id"],))
        for target in targets:
            lease = target["lease"]
            db.execute("INSERT INTO currency_hosting_resources VALUES (?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(resource_id) DO UPDATE SET session_id=excluded.session_id,holder=excluded.holder,fence=excluded.fence,lease_id=excluded.lease_id,job_id=excluded.job_id,tick_start=excluded.tick_start,tick_end=excluded.tick_end,active=1,target=excluded.target", (target["resourceId"], payload["sessionId"], owner, lease["holderId"], lease["fencingToken"], lease["leaseId"], target["jobId"], target["tickStart"], target["tickEnd"], 1, canonical(target)))
            db.execute("INSERT INTO currency_hosting_intervals VALUES (?,?,?,?,?,0)", (target["jobId"], payload["sessionId"], target["resourceId"], target["tickStart"], target["tickEnd"]))
            cp = finite_json(target["checkpointCanonical"], self.service.config.policy["maximumInputBytes"])
            for body in cp["bodies"]:
                db.execute("INSERT INTO currency_hosting_entities VALUES (?,?,?)", (payload["sessionId"], body["entityId"], target["resourceId"]))
        body = {"format": HOSTING_PLAN_FORMAT, "planId": reference, "mode": payload["mode"], "issuedAt": now, "expiresAt": expires, "sources": payload["sources"], "targets": targets}
        signed = {"body": body, "signerPublicKeyHex": pub, "signatureHex": sign_hex(key, signing_bytes(body, "particle.contribution.hosting-plan", HOSTING_PLAN_FORMAT))}
        db.execute("INSERT INTO currency_hosting_plans VALUES (?,?,?)", (reference, owner, canonical(signed)))
        for target in targets:
            db.execute("INSERT INTO currency_hosting_assignments VALUES (?,?)", (target["jobId"], reference))
        return {"plan": signed}

    def realm_plan(self, db, payload, identity, reference, now):
        """Leases for accepted live realm jobs: a region each, under a realm.host lease, its checks drawn now."""
        require(payload["mode"] == "regions" and payload["sources"] == [], "realm-plan-shape-invalid")
        require(1 <= len(payload["targets"]) <= 64, "hosting-plan-size-invalid")
        owner = identity["passportId"]
        key = self.service.config.private_key
        pub = public_key_hex(key)
        targets, seen, schedules = [], set(), []
        for target in payload["targets"]:
            exact(target, {"resourceId", "jobId", "checkpointCanonical", "checkpointDigest"})
            realm_id(target["resourceId"], "object"); digest_id(target["jobId"]); digest_id(target["checkpointDigest"])
            require(target["resourceId"] not in seen, "hosting-duplicate-target")
            seen.add(target["resourceId"])
            job, terms = self.service._job(db, {"jobId": target["jobId"]}, identity)
            spec = terms["job"]
            require(job["owner"] == owner and job["state"] == "funded" and now < job["deadline"], "hosting-target-not-funded", 409)
            require("acceptBy" not in spec or spec.get("acceptedAt") is not None, "hosting-lease-not-accepted", 409)
            require(spec["mode"] == payload["mode"] and spec["sessionId"] == payload["sessionId"], "hosting-job-context-mismatch")
            workload = validate_realm_live_input(spec, self.service.config.policy)
            require(target["resourceId"] == workload["regionId"] and target["checkpointCanonical"] == spec["inputCanonical"]
                    and target["checkpointDigest"] == spec["checkpointDigest"], "hosting-checkpoint-unbound")
            prior = db.execute("SELECT * FROM currency_hosting_resources WHERE resource_id=?", (target["resourceId"],)).fetchone()
            require(prior is None or (prior["owner"] == owner and not prior["active"]), "hosting-target-busy", 409)
            fence = (prior["fence"] if prior else 0) + 1
            start, end = int(spec["tickStart"]), int(spec["tickEnd"])
            overlap = db.execute("SELECT 1 FROM currency_hosting_intervals WHERE session_id=? AND resource_id=? AND tick_start<? AND tick_end>?", (payload["sessionId"], target["resourceId"], end, start)).fetchone()
            require(overlap is None, "hosting-interval-already-assigned", 409)
            # One lease for the whole interval at the realm's rate, with a minute's grace, within the job's deadline.
            span = math.ceil((end - start) * 1000 / workload["rate"]) + 60000
            lease = {"format": "realm-authority-lease-v1", "realmId": workload["realmId"], "branchId": workload["branchId"],
                     "resourceId": target["resourceId"], "policy": "host", "holderId": job["worker"], "issuerId": key_id(pub, "realm"),
                     "actions": ["realm.host"], "fencingToken": fence, "issuedAt": now, "notBefore": now,
                     "expiresAt": min(job["deadline"], now + span), "renewalOf": prior["lease_id"] if prior else None,
                     "delegationGrantId": None, "fallback": None, "signer": {"publicKeyHex": pub, "fingerprint": fingerprint(pub)}}
            lease_id = content_id(lease, "realm-network.authority", lease["format"])
            lease = {**lease, "leaseId": lease_id, "signatureHex": sign_hex(key, signing_bytes(lease, "realm-network.authority.signature", lease["format"]))}
            targets.append({**target, "lease": lease, "tickStart": start, "tickEnd": end})
            schedules.append((target["jobId"], realm_check_schedule(start // REALM_LIVE_WINDOW_TICKS, end // REALM_LIVE_WINDOW_TICKS)))
        for target in targets:
            lease = target["lease"]
            db.execute("INSERT INTO currency_hosting_resources VALUES (?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(resource_id) DO UPDATE SET session_id=excluded.session_id,holder=excluded.holder,fence=excluded.fence,lease_id=excluded.lease_id,job_id=excluded.job_id,tick_start=excluded.tick_start,tick_end=excluded.tick_end,active=1,target=excluded.target", (target["resourceId"], payload["sessionId"], owner, lease["holderId"], lease["fencingToken"], lease["leaseId"], target["jobId"], target["tickStart"], target["tickEnd"], 1, canonical(target)))
            db.execute("INSERT INTO currency_hosting_intervals VALUES (?,?,?,?,?,0)", (target["jobId"], payload["sessionId"], target["resourceId"], target["tickStart"], target["tickEnd"]))
        for job_id, windows in schedules:
            db.execute("INSERT INTO currency_realm_schedules VALUES (?,?,0)", (job_id, canonical(windows)))
        body = {"format": HOSTING_PLAN_FORMAT, "planId": reference, "mode": payload["mode"], "issuedAt": now,
                "expiresAt": min(target["lease"]["expiresAt"] for target in targets), "sources": [], "targets": targets}
        signed = {"body": body, "signerPublicKeyHex": pub, "signatureHex": sign_hex(key, signing_bytes(body, "particle.contribution.hosting-plan", HOSTING_PLAN_FORMAT))}
        db.execute("INSERT INTO currency_hosting_plans VALUES (?,?,?)", (reference, owner, canonical(signed)))
        for target in targets:
            db.execute("INSERT INTO currency_hosting_assignments VALUES (?,?)", (target["jobId"], reference))
        return {"plan": signed}

    def _realm_job(self, db, payload, identity):
        row, terms = self.service._job(db, payload, identity)
        spec = terms["job"]
        require(spec["workloadKind"] == REALM_LIVE_KIND, "realm-live-job-required")
        require(identity["passportId"] == row["worker"], "worker-required", 403)
        require(payload["assignmentEpoch"] == spec["assignmentEpoch"], "assignment-binding-invalid", 409)
        resource = db.execute("SELECT * FROM currency_hosting_resources WHERE job_id=? AND active=1 AND holder=?", (row["id"], row["worker"])).fetchone()
        require(resource is not None, "hosting-plan-required", 409)
        return row, spec, resource, json.loads(spec["inputCanonical"])

    def realm_commit(self, db, payload, identity, reference, now):
        """A host's window of a live realm, committed in order; the answer names a check when one falls on it."""
        exact(payload, {"jobId", "assignmentEpoch", "leaseId", "window"})
        row, spec, resource, value = self._realm_job(db, payload, identity)
        lease = json.loads(resource["target"])["lease"]
        require(payload["leaseId"] == lease["leaseId"], "realm-window-lease-mismatch", 409)
        window = exact(payload["window"], {"index", "entries"})
        size = value["windowTicks"]
        first, end = int(spec["tickStart"]) // size, int(spec["tickEnd"]) // size
        index = integer(window["index"], first, end - 1)
        entries = window["entries"]
        require(type(entries) is list and len(entries) <= REALM_LIVE_MAXIMUM_ENTRIES, "realm-window-entries-invalid")
        for entry in entries:
            realm_window_entry(entry, index, size)
        require(len({entry["travelerId"] for entry in entries}) == len(entries), "realm-window-traveler-duplicate")
        body = {"index": index, "entries": entries}
        prior = db.execute("SELECT body FROM currency_realm_windows WHERE job_id=? AND idx=?", (row["id"], index)).fetchone()
        if prior:
            require(json.loads(prior[0]) == body, "realm-window-already-committed", 409)
            check = db.execute("SELECT body FROM currency_realm_checks WHERE job_id=? AND idx=?", (row["id"], index)).fetchone()
            return {"committed": True, "index": index, "challenge": json.loads(check[0]) if check else None}
        require(row["state"] == "funded" and row["result"] is None and now < lease["expiresAt"] and now < row["deadline"], "realm-window-closed", 409)
        committed = db.execute("SELECT count(*) FROM currency_realm_windows WHERE job_id=?", (row["id"],)).fetchone()[0]
        require(index == first + committed, "realm-window-out-of-order", 409)
        db.execute("INSERT INTO currency_realm_windows VALUES (?,?,?)", (row["id"], index, canonical(body)))
        schedule = db.execute("SELECT windows,owed FROM currency_realm_schedules WHERE job_id=?", (row["id"],)).fetchone()
        # A check drawn for a window without Travelers falls on the next one with some.
        owed = schedule["owed"] + json.loads(schedule["windows"]).count(index)
        challenge = None
        if owed and entries:
            entry = entries[secrets.randbelow(len(entries))]
            challenge = {"jobId": row["id"], "index": index, "travelerId": entry["travelerId"], "firstTick": entry["firstTick"],
                         "ticks": entry["ticks"], "nonce": secrets.token_hex(16), "issuedAt": now,
                         "expiresAt": min(lease["expiresAt"], now + REALM_LIVE_ANSWER_MS)}
            challenge["challengeId"] = content_id(challenge, "particle.contribution.realm-host", REALM_LIVE_CHECK_FORMAT)
            db.execute("INSERT INTO currency_realm_checks VALUES (?,?,?,?,NULL)", (challenge["challengeId"], row["id"], index, canonical(challenge)))
            owed -= 1
        db.execute("UPDATE currency_realm_schedules SET owed=? WHERE job_id=?", (owed, row["id"]))
        return {"committed": True, "index": index, "challenge": challenge}

    def realm_answer(self, db, payload, identity, reference, now):
        """A check's batch: bound to the window's commitment, and to the inputs its Traveler signed."""
        from .resource_work import realm_host_input
        from .workload import finite_json
        exact(payload, {"jobId", "assignmentEpoch", "challengeId", "batchCanonical", "inputWindow"})
        row, spec, resource, value = self._realm_job(db, payload, identity)
        digest_id(payload["challengeId"])
        check = db.execute("SELECT * FROM currency_realm_checks WHERE id=? AND job_id=?", (payload["challengeId"], row["id"])).fetchone()
        require(check is not None, "realm-check-not-issued", 403)
        answer = {"batchCanonical": payload["batchCanonical"], "inputWindow": payload["inputWindow"]}
        if check["answer"]:
            require(json.loads(check["answer"]) == answer, "realm-check-answer-conflict", 409)
            return {"accepted": True, "challengeId": check["id"]}
        body = json.loads(check["body"])
        require(row["state"] == "funded" and row["result"] is None and now < body["expiresAt"], "realm-check-answer-late", 409)
        batch = finite_json(payload["batchCanonical"], self.service.config.policy["maximumInputBytes"])
        require(canonical(batch) == payload["batchCanonical"], "realm-check-batch-not-canonical")
        realm_host_input(batch)
        require(len(batch["travelers"]) == 1 and batch["travelers"][0]["travelerId"] == body["travelerId"]
                and batch["realmId"] == value["realm"] and batch["rate"] == value["rate"]
                and batch["firstTick"] == body["firstTick"] and batch["ticks"] == body["ticks"], "realm-check-batch-binding")
        window = json.loads(db.execute("SELECT body FROM currency_realm_windows WHERE job_id=? AND idx=?", (row["id"], check["idx"])).fetchone()[0])
        entry = next(item for item in window["entries"] if item["travelerId"] == body["travelerId"])
        require(content_id(payload["batchCanonical"], "particle-currency.workload", "particle-contribution-workload-v1") == entry["batchDigest"], "realm-check-batch-uncommitted", 409)
        statement = verify_realm_input_window(payload["inputWindow"], value["realm"], body["travelerId"], body["firstTick"], body["ticks"])
        # A host may step a tick without the Traveler's input (it came late), never with one it did not send.
        sent = statement["inputs"][body["firstTick"] - statement["firstTick"]:]
        require(all(applied is None or applied == sent[offset] for offset, applied in enumerate(batch["travelers"][0]["inputs"])),
                "realm-check-input-not-sent", 409)
        db.execute("UPDATE currency_realm_checks SET answer=? WHERE id=?", (canonical(answer), check["id"]))
        return {"accepted": True, "challengeId": check["id"]}

    def validate_realm_result(self, db, row, spec, payload, limit):
        """An interval's result: every window committed and every check answered, ready for validators to replay."""
        from .workload import finite_json
        digest_id(payload["resultDigest"])
        require(payload["resultDigest"] == content_id(payload["resultCanonical"], "particle-currency.result", "particle-contribution-result-v1"), "result-digest-invalid")
        value = finite_json(payload["resultCanonical"], limit)
        exact(value, {"kind", "jobId", "assignmentEpoch", "inputDigest", "runtimeManifestDigest", "checkpointDigest", "tickStart", "tickEnd",
                      "windows", "commitmentsDigest", "checks"})
        require(value["kind"] == REALM_LIVE_RESULT_KIND and all(value[key] == spec[key] for key in (
            "jobId", "assignmentEpoch", "inputDigest", "runtimeManifestDigest", "checkpointDigest", "tickStart", "tickEnd")), "realm-result-binding-invalid")
        size = json.loads(spec["inputCanonical"])["windowTicks"]
        first, end = int(spec["tickStart"]) // size, int(spec["tickEnd"]) // size
        windows = [json.loads(item[0]) for item in db.execute("SELECT body FROM currency_realm_windows WHERE job_id=? ORDER BY idx", (row["id"],)).fetchall()]
        require(value["windows"] == end - first == len(windows), "realm-result-windows-incomplete", 409)
        require(value["commitmentsDigest"] == content_id(windows, "particle.contribution.realm-host", REALM_LIVE_COMMITMENTS_FORMAT), "realm-result-commitments-mismatch", 409)
        checks = db.execute("SELECT * FROM currency_realm_checks WHERE job_id=? ORDER BY idx", (row["id"],)).fetchall()
        require(type(value["checks"]) is list and len(value["checks"]) == len(checks), "realm-result-checks-mismatch", 409)
        for claimed, check in zip(value["checks"], checks):
            exact(claimed, {"challengeId", "index", "travelerId", "batchCanonical", "posesDigest"})
            require(check["answer"] is not None, "realm-check-unanswered", 409)
            body = json.loads(check["body"])
            entry = next(item for item in windows[check["idx"] - first]["entries"] if item["travelerId"] == body["travelerId"])
            require(claimed["challengeId"] == check["id"] and claimed["index"] == check["idx"] and claimed["travelerId"] == body["travelerId"]
                    and claimed["batchCanonical"] == json.loads(check["answer"])["batchCanonical"] and claimed["posesDigest"] == entry["posesDigest"],
                    "realm-result-check-mismatch", 409)
        return value

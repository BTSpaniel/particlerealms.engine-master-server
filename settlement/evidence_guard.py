# SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha
"""Private, sealed replay transcripts for the bounded scalar Blast profile.

Each admitted participant commits before anyone receives the worker's replay or
an unpredictable checkpoint challenge. This closes copying through the service;
it is not a proof of execution and cannot prevent out-of-band collusion. Honest
independent auditors remain required. Commitments survive restart; clients that
lose their private salts cannot replace them and must refund or reassign safely.
"""
import json
import re
import secrets

from .contracts import canonical, content_id, digest_id, exact, integer, require
from .workload import bounded_snapshot, finite_json

POLICY_FORMAT = "particle-sealed-replay-policy-v1"
PROFILE = "blast-operation-checkpoints-v1"
COMMITMENT_FORMAT = "particle-sealed-replay-commitment-v1"
CHECKPOINT_FORMAT = "particle-replay-checkpoint-v1"
BINDINGS = ("jobId", "assignmentEpoch", "inputDigest", "runtimeManifestDigest", "checkpointDigest")
MAX_CHECKPOINT_BYTES = 32768
MAX_CHECKPOINTS = 256


def validate_evidence_policy(value):
    exact(value, {"format", "profile", "sampleCount"})
    require(value["format"] == POLICY_FORMAT and value["profile"] == PROFILE, "evidence-policy-not-supported")
    integer(value["sampleCount"], 1, 4)
    return dict(value)


def pin_policy(value, spec):
    if value is None:
        return None
    policy = validate_evidence_policy(value)
    require(spec["workloadKind"] == "blast-scalar-v1" and spec["mode"] == "batch", "evidence-profile-not-supported", 403)
    source = finite_json(spec["inputCanonical"], 262144)
    require(type(source) is dict and type(source.get("operations")) is list, "replay-operations-invalid")
    integer(len(source["operations"]), 1, MAX_CHECKPOINTS)
    require(type(source.get("checkpoint")) is dict, "replay-start-checkpoint-invalid")
    # A size gate only: do not use this Python serialization as a commitment.
    # Replay may grow further; every submitted sample is bounded again later.
    initial_bytes = len(json.dumps(source["checkpoint"], ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode("utf-8"))
    require(initial_bytes <= MAX_CHECKPOINT_BYTES, "replay-start-checkpoint-too-large")
    return policy


def commitment_body(spec, result_digest, trace_digests, salt):
    """Public cross-runtime commitment recipe; monetary contracts use no floats."""
    return {"format": COMMITMENT_FORMAT, **{key: spec[key] for key in BINDINGS},
            "resultDigest": result_digest, "traceDigests": trace_digests, "salt": salt}


def commitment_digest(spec, result_digest, trace_digests, salt):
    return content_id(commitment_body(spec, result_digest, trace_digests, salt),
                      "particle-currency.replay-commitment", COMMITMENT_FORMAT)


def checkpoint_digest(text):
    # Hash the exact browser canonical string, never a Python float reserialization.
    return content_id(text, "particle-currency.replay-checkpoint", CHECKPOINT_FORMAT)


class EvidenceGuard:
    pin_policy = staticmethod(pin_policy)

    def __init__(self, service):
        self.service = service

    @staticmethod
    def guarded(terms):
        return terms.get("evidencePolicy") is not None

    def _policy(self, terms):
        require(self.guarded(terms), "sealed-evidence-not-required", 409)
        return pin_policy(terms["evidencePolicy"], terms["job"])

    @staticmethod
    def _participants(spec):
        participants = [spec["workerPassportId"], *spec["verifierPassportIds"]]
        require(len(participants) == 3 and len(set(participants)) == 3, "sealed-participants-invalid", 409)
        return participants

    @staticmethod
    def _binding(payload, spec):
        require(all(payload[key] == spec[key] for key in BINDINGS), "assignment-binding-invalid", 409)

    def _authorize(self, db, row, terms, identity, now):
        self._policy(terms)
        spec, owner = terms["job"], identity["passportId"]
        require(owner in self._participants(spec), "assigned-replay-participant-required", 403)
        role = "worker" if owner == spec["workerPassportId"] else "validator"
        scope = "currency.host" if role == "worker" else "currency.verify"
        require(identity.get("grant") is None or scope in identity["grant"]["scopes"], "grant-purpose-denied", 403)
        admission = db.execute("SELECT admitted,operator_id FROM currency_admissions WHERE passport_id=?", (owner,)).fetchone()
        current = self.service._operator(owner)
        pinned = next((item for item in terms["admissions"] if item["passportId"] == owner), None)
        require(admission is not None and admission["admitted"] and pinned
                and admission["operator_id"] == pinned["operatorId"] == current["operatorId"]
                and role in current["roles"], "participant-not-admitted", 409)
        # Blind validators can finish before the worker. The worker must bind its
        # result before sealing, so a challenge still cannot precede that result.
        require(row["state"] == "funded" and (role != "worker" or row["result"] is not None)
                and now < row["deadline"], "verification-closed", 409)
        return current["operatorId"]

    def _commits(self, db, spec):
        return db.execute("SELECT * FROM currency_replay_commits WHERE job_id=? AND epoch=? ORDER BY passport_id",
                          (spec["jobId"], spec["assignmentEpoch"])).fetchall()

    def _challenge(self, db, spec):
        value = db.execute("SELECT body FROM currency_replay_challenges WHERE job_id=? AND epoch=?",
                           (spec["jobId"], spec["assignmentEpoch"])).fetchone()
        return json.loads(value[0]) if value else None

    def status(self, db, row, terms, owner):
        if not self.guarded(terms):
            return None
        policy, spec = self._policy(terms), terms["job"]
        require(owner in [row["owner"], *self._participants(spec)], "job-not-authorized", 403)
        commits = self._commits(db, spec)
        complete = len(commits) == 3 and all(item["reveal"] is not None for item in commits)
        own = next((item for item in commits if item["passport_id"] == owner), None)
        challenge = self._challenge(db, spec)
        return {"policy": policy, "phase": "complete" if complete else "reveal" if challenge else "commit",
                "challenge": {key: challenge[key] for key in ("challengeId", "nonce", "checkpointIndices")} if challenge else None,
                "committed": own is not None,
                "revealed": own is not None and own["reveal"] is not None}

    def commit(self, db, row, terms, payload, identity, reference, now):
        exact(payload, {*BINDINGS, "commitmentDigest"})
        spec, owner = terms["job"], identity["passportId"]
        self._binding(payload, spec)
        operator = self._authorize(db, row, terms, identity, now)
        digest_id(payload["commitmentDigest"])
        prior = next((item for item in self._commits(db, spec) if item["passport_id"] == owner), None)
        if prior:
            require(prior["commitment_digest"] == payload["commitmentDigest"], "replay-already-committed", 409)
        else:
            db.execute("INSERT INTO currency_replay_commits VALUES (?,?,?,?,?,?,?,NULL)",
                       (spec["jobId"], spec["assignmentEpoch"], owner, operator, payload["commitmentDigest"], reference, now))
        if len(self._commits(db, spec)) == 3 and self._challenge(db, spec) is None:
            count = len(json.loads(spec["inputCanonical"])["operations"])
            # The final checkpoint is mandatory. Earlier locations and the nonce
            # are drawn only after every participant has irreversibly sealed.
            indices = sorted(secrets.SystemRandom().sample(range(1, count), min(terms["evidencePolicy"]["sampleCount"], count - 1)) + [count])
            body = {"format": "particle-replay-challenge-v1", **{key: spec[key] for key in BINDINGS},
                    "nonce": secrets.token_hex(32), "checkpointIndices": indices}
            body["challengeId"] = content_id(body, "particle-currency.replay-challenge", body["format"])
            db.execute("INSERT INTO currency_replay_challenges VALUES (?,?,?)", (spec["jobId"], spec["assignmentEpoch"], canonical(body)))
        return {"accepted": True, "jobId": row["id"], "readyToSettle": False, "state": row["state"],
                "evidenceGuard": self.status(db, row, terms, owner)}

    def _validate_reveal(self, db, row, terms, payload, commitment):
        exact(payload, {*BINDINGS, "resultDigest", "traceDigests", "salt", "challengeId", "checkpoints"})
        spec = terms["job"]
        self._binding(payload, spec)
        digest_id(payload["resultDigest"]); digest_id(payload["challengeId"])
        require(type(payload["salt"]) is str and re.fullmatch(r"[0-9a-f]{64}", payload["salt"]), "replay-salt-invalid")
        count = len(json.loads(spec["inputCanonical"])["operations"])
        require(type(payload["traceDigests"]) is list and len(payload["traceDigests"]) == count, "replay-trace-length-invalid")
        for digest in payload["traceDigests"]:
            digest_id(digest)
        require(commitment_digest(spec, payload["resultDigest"], payload["traceDigests"], payload["salt"]) == commitment["commitment_digest"], "replay-commitment-mismatch", 409)
        challenge = self._challenge(db, spec)
        require(challenge is not None and payload["challengeId"] == challenge["challengeId"], "replay-challenge-invalid", 409)
        checkpoints = payload["checkpoints"]
        require(type(checkpoints) is list and len(checkpoints) == len(challenge["checkpointIndices"]), "replay-checkpoints-invalid")
        indices = []
        for checkpoint in checkpoints:
            exact(checkpoint, {"index", "snapshotCanonical"})
            index = integer(checkpoint["index"], 1, count)
            indices.append(index)
            value = finite_json(checkpoint["snapshotCanonical"], MAX_CHECKPOINT_BYTES)
            bounded_snapshot(value)
            require(checkpoint_digest(checkpoint["snapshotCanonical"]) == payload["traceDigests"][index - 1], "replay-checkpoint-digest-invalid", 409)
            if index == count and commitment["passport_id"] == spec["workerPassportId"]:
                final = finite_json(json.loads(row["result"])["resultCanonical"], terms["maximumInputBytes"])["finalSnapshot"]
                # Python container equality conflates JSON true/false with1/0.
                # Compare typed JSON while preserving legitimate floating state;
                # monetary canonical() rejects floats and cannot be used here.
                normalized = lambda item: json.dumps(item, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)
                require(normalized(value) == normalized(final), "replay-final-checkpoint-invalid", 409)
        require(sorted(indices) == challenge["checkpointIndices"], "replay-checkpoint-selection-invalid", 409)

    def reveal(self, db, row, terms, payload, identity, reference, now):
        self._authorize(db, row, terms, identity, now)
        spec, owner = terms["job"], identity["passportId"]
        prior = next((item for item in self._commits(db, spec) if item["passport_id"] == owner), None)
        require(prior is not None, "replay-commitment-required", 409)
        self._validate_reveal(db, row, terms, payload, prior)
        if prior["reveal"] is not None:
            require(json.loads(prior["reveal"]) == payload, "replay-already-revealed", 409)
        else:
            db.execute("UPDATE currency_replay_commits SET reveal=? WHERE job_id=? AND epoch=? AND passport_id=?",
                       (canonical(payload), spec["jobId"], spec["assignmentEpoch"], owner))
        commits = self._commits(db, spec)
        complete = len(commits) == 3 and all(item["reveal"] is not None for item in commits)
        match = False
        if complete:
            reveals = [json.loads(item["reveal"]) for item in commits]
            result = json.loads(row["result"])
            match = all(item["resultDigest"] == result["resultDigest"] and item["traceDigests"] == reveals[0]["traceDigests"] for item in reveals)
            if match:
                for commitment in commits:
                    if commitment["passport_id"] not in spec["verifierPassportIds"]:
                        continue
                    vote = {**{key: spec[key] for key in BINDINGS if key != "checkpointDigest"},
                            "resultDigest": result["resultDigest"], "replayDigest": result["resultDigest"], "accepted": True}
                    existing = db.execute("SELECT body FROM currency_evidence WHERE job_id=? AND operator_id=?", (row["id"], commitment["operator_id"])).fetchone()
                    require(existing is None or json.loads(existing[0]) == vote, "sealed-evidence-conflict", 409)
                    if existing is None:
                        db.execute("INSERT INTO currency_evidence VALUES (?,?,?,?,?)", (row["id"], commitment["operator_id"], commitment["passport_id"], commitment["request_digest"], canonical(vote)))
            else:
                db.execute("UPDATE currency_jobs SET state='disputed' WHERE id=?", (row["id"],))
        return {"accepted": True, "jobId": row["id"], "readyToSettle": complete and match,
                "state": "disputed" if complete and not match else row["state"],
                "evidenceGuard": self.status(db, row, terms, owner)}

    def require_settle(self, db, row, terms):
        if not self.guarded(terms):
            return
        self._policy(terms)
        spec = terms["job"]
        commits = self._commits(db, spec)
        require({item["passport_id"] for item in commits} == set(self._participants(spec))
                and all(item["reveal"] is not None for item in commits), "sealed-evidence-incomplete", 409)
        reveals = []
        for commitment in commits:
            payload = json.loads(commitment["reveal"])
            self._validate_reveal(db, row, terms, payload, commitment)
            reveals.append(payload)
        result = json.loads(row["result"])
        require(all(item["resultDigest"] == result["resultDigest"] and item["traceDigests"] == reveals[0]["traceDigests"] for item in reveals), "sealed-evidence-mismatch", 409)

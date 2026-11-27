# SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha
"""Entity registry: the ledger's word on who owns each World Kit entity, which world hosts it, and its away-lock.

An entity (engine/network/realm/entity) is generated, owned and hosted by a world. Three facts about it are
decided here and nowhere else: its owner, its host world, and whether it is locked for travel. Every change
is one SQLite write transaction with the request's durable dedupe row, so a request sent twice gives one
receipt, before and after a restart.

    register  the world's host brings the owner's signed mint request; the ledger picks the mint nonce
    transfer  the owner names a new owner
    anchor    the host of record names the entity's latest event, so a holder can tell an old copy from the latest
    lock      the owner locks the entity for another world, until a deadline on the ledger's clock
    accept    that world's host takes it: the lock is spent and that world becomes the host of record
    reject    that world's host refuses it: the lock is spent and nothing else changes
    reclaim   the owner takes it back after the deadline, if nobody accepted or rejected
    recover   the owner takes it back from a world that accepted it and then never anchored its arrival
    retire    the owner ends it
    hold      the owner records that it holds the history up to the anchored event
    attend    a world's host says it is still there
    forfeit   the owner rewinds the anchored event to the last one it holds, when the host has been silent too long
    fork      anyone shows two histories of one entity that the same host anchored; the ledger stops hearing that host
    status    anyone reads the signed current record
    history   anyone reads the receipts of an entity's changes since a version

A locked entity can leave the lock one way only: the first of accept, reject and reclaim to commit wins.

A world that accepts an entity owes the ledger an anchor: the arrival it wrote. Until it anchors, the entity is
arriving. Its owner cannot transfer, lock or retire it, and once ARRIVAL_ANCHOR_MS have passed on the ledger's
clock the owner can recover it. Recovery hands the host's role back to the world the entity left. The first of
the new host's anchor and the owner's recovery to commit wins, so a host that went silent cannot strand it.

A host that is gone cannot hold an entity back. Leaving needs nothing from the host: the owner locks, and the world that
accepts continues the history from the anchored event. What a dead host can take with it is an event it anchored and
gave to nobody. So an owner records what it holds, every host action marks the host as attending, and once a host has
been silent for HOST_SILENCE_MS the owner may forfeit: the anchored event goes back to the last one the owner holds.

The ledger does not read histories, so it cannot see a host anchor an event and later anchor a history that does not
contain it. Whoever holds both histories can show it: two runs of events from the place they part, each ending at an
event that host anchored. From then on the host is rejected. It cannot register, anchor, accept or attend, so every
entity it hosts stays at its last anchored event, the forked entity goes back to the last event both histories share,
and the owners can leave at once: a lock needs nothing from the host, and neither recover nor forfeit waits.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re

from .contracts import canonical, content_id, digest_id, exact, integer, passport_id, require, signing_bytes
from .identity import fingerprint, key_id, public_key_hex, verify, verify_lineage, verify_passport_record
from .migrations import ColumnSpec, Migration

RECEIPT_FORMAT = "particle-entity-ledger-receipt-v1"
STATUS_FORMAT = "particle-entity-ledger-status-v1"
REQUEST_FORMAT = "realm-entity-request-v1"
EVENT_FORMAT = "realm-entity-event-v1"
FORK_MAX_RUN = 64
OWNER_SCOPE = "entity.own"
HOST_SCOPE = "realm.entity.host"
ACTIONS = ("entity.register", "entity.transfer", "entity.anchor", "entity.lock", "entity.accept", "entity.reject", "entity.reclaim", "entity.recover", "entity.retire", "entity.status", "entity.history",
           "entity.hold", "entity.attend", "entity.forfeit", "entity.fork")
MAX_LOCK_MS = 30 * 24 * 60 * 60 * 1000
# How long a world that accepted an entity has to anchor its arrival before the owner may recover it.
ARRIVAL_ANCHOR_MS = 60 * 60 * 1000
# How long a host must have done nothing on the ledger before an owner may rewind to the last event it holds.
HOST_SILENCE_MS = 7 * 24 * 60 * 60 * 1000
_ENTITY_ID = r"prid:v1:object:[0-9a-f]{64}"
_REALM_ID = r"prid:v1:realm:[0-9a-f]{64}"
_WORLD_NAME = r"[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?"
_CLASSES = ("item", "structure", "creature", "character", "mind")
_RIGHTS = ("licenseExpression", "entry", "replication", "export", "modification", "modelTraining")

ENTITY_MIGRATION = Migration(
    migration_id="0013_entity_registry",
    description="World Kit entities: owner, host world, away-lock and latest event, with one signed receipt per change",
    statements=(
        "CREATE TABLE entity_records (entity_id TEXT PRIMARY KEY, mint_proposal_id TEXT NOT NULL UNIQUE, owner TEXT NOT NULL, home_world TEXT NOT NULL, host_world TEXT NOT NULL, host_owner TEXT NOT NULL, status TEXT NOT NULL CHECK(status IN ('active','locked','retired')), version INTEGER NOT NULL CHECK(version>0), head_event_id TEXT, head_sequence INTEGER NOT NULL, lock TEXT, updated_sequence INTEGER NOT NULL)",
        "CREATE INDEX entity_records_owner ON entity_records(owner,status)",
        "CREATE TABLE entity_transactions (sequence INTEGER PRIMARY KEY AUTOINCREMENT, transaction_id TEXT NOT NULL UNIQUE, entity_id TEXT NOT NULL REFERENCES entity_records(entity_id), kind TEXT NOT NULL, created_at INTEGER NOT NULL, receipt TEXT NOT NULL)",
        "CREATE INDEX entity_transactions_entity ON entity_transactions(entity_id,sequence)",
    ),
    required_columns={"entity_records": {"entity_id": ColumnSpec("TEXT", primary_key=True), "owner": ColumnSpec("TEXT", not_null=True),
                                         "version": ColumnSpec("INTEGER", not_null=True), "status": ColumnSpec("TEXT", not_null=True)}},
    required_unique_keys={"entity_records": (("mint_proposal_id",),)},
)


ENTITY_HOST_MIGRATION = Migration(
    migration_id="0014_entity_hosts",
    description="World Kit hosts: when each world's host last did anything on the ledger",
    statements=("CREATE TABLE entity_hosts (host_owner TEXT PRIMARY KEY, attended_at INTEGER NOT NULL)",),
    required_columns={"entity_hosts": {"host_owner": ColumnSpec("TEXT", primary_key=True), "attended_at": ColumnSpec("INTEGER", not_null=True)}},
)


ENTITY_FAULT_MIGRATION = Migration(
    migration_id="0015_entity_host_faults",
    description="World Kit hosts that anchored two histories of one entity, and are not heard again",
    statements=("CREATE TABLE entity_host_faults (host_owner TEXT PRIMARY KEY, rejected_at INTEGER NOT NULL, entity_id TEXT NOT NULL, transaction_id TEXT NOT NULL)",),
    required_columns={"entity_host_faults": {"host_owner": ColumnSpec("TEXT", primary_key=True), "rejected_at": ColumnSpec("INTEGER", not_null=True)}},
)


def entity_id(value):
    require(type(value) is str and re.fullmatch(_ENTITY_ID, value), "entity-id-invalid")
    return value


def world_id(world):
    """A world's id follows from its name and its owner's Passport, as engine/network/realm/entity derives it."""
    exact(world, {"name", "ownerPassportId"})
    require(type(world["name"]) is str and re.fullmatch(_WORLD_NAME, world["name"]), "entity-world-invalid")
    material = {"type": "realm", "control": {"entityWorld": {"name": world["name"], "ownerPassportId": passport_id(world["ownerPassportId"])}}}
    return "prid:v1:realm:" + hashlib.sha256(signing_bytes(material, "realm-network.identity", "prid-v1")).hexdigest()


def mint_seed(mint_proposal_id, owner_commitment, authority_nonce):
    return content_id({"mintProposalId": mint_proposal_id, "ownerCommitment": owner_commitment, "authorityNonce": authority_nonce},
                      "realm-network.entity.mint-seed", "v1")


def derived_entity_id(mint_proposal_id, seed):
    material = {"type": "object", "control": {"realmEntity": {"mintProposalId": mint_proposal_id, "mintSeed": seed}}}
    return "prid:v1:object:" + hashlib.sha256(signing_bytes(material, "realm-network.identity", "prid-v1")).hexdigest()


def verify_owner_mint_request(request, identity_proof, host_passport_id, now):
    """Check the owner's signed mint request and the device grant it was signed under. Returns (request, world id)."""
    exact(request, {"format", "kind", "entityId", "worldId", "ownerPassportId", "basis", "body", "requestedAt", "issuer", "requestId", "signatureHex"})
    require(request["format"] == REQUEST_FORMAT and request["kind"] == "mint" and request["entityId"] is None and request["basis"] is None, "entity-mint-request-invalid")
    owner = passport_id(request["ownerPassportId"])
    requested_at = integer(request["requestedAt"])
    require(requested_at <= now + 30000, "entity-mint-request-from-the-future")
    body = exact(request["body"], {"world", "entityClass", "recipeRoot", "ownerCommitment", "rights"})
    require(body["entityClass"] in _CLASSES, "entity-class-invalid")
    digest_id(body["recipeRoot"]); digest_id(body["ownerCommitment"])
    rights = exact(body["rights"], set(_RIGHTS))
    require(type(rights["licenseExpression"]) is str and re.fullmatch(r"[A-Za-z0-9.+() -]{1,256}", rights["licenseExpression"])
            and all(rights[key] in ("allow", "deny", "prompt") for key in _RIGHTS[1:]), "entity-rights-invalid")
    world = world_id(body["world"])
    require(body["world"]["ownerPassportId"] == host_passport_id, "entity-world-host-required", 403)
    require(type(request["worldId"]) is str and request["worldId"] == world, "entity-world-mismatch")
    issuer = exact(request["issuer"], {"fingerprint", "publicKeyHex", "deviceId", "passportId"})
    require(issuer["passportId"] == owner and fingerprint(issuer["publicKeyHex"]) == issuer["fingerprint"]
            and key_id(issuer["publicKeyHex"], "device") == issuer["deviceId"], "entity-request-issuer-invalid", 401)
    unsigned = {key: value for key, value in request.items() if key not in ("requestId", "signatureHex")}
    require(request["requestId"] == content_id(unsigned, "realm-network.entity.request", REQUEST_FORMAT), "entity-request-id-invalid", 401)
    verify(issuer["publicKeyHex"], request["signatureHex"], signing_bytes(unsigned, "realm-network.entity.request.signature", REQUEST_FORMAT))
    # The owner's authority: their Passport lineage, and a device grant from the key that was theirs when it was issued.
    proof = exact(identity_proof, {"passportLineage", "deviceGrant"})
    lineage = verify_lineage(proof["passportLineage"], now)
    require(lineage["passportId"] == owner and not lineage["revoked"], "entity-owner-identity-invalid", 401)
    grant = exact(proof["deviceGrant"], {"format", "passportId", "deviceId", "devicePublicKeyHex", "deviceFingerprint", "label", "scopes", "issuedAt", "expiresAt", "issuer", "grantId", "signatureHex"})
    verify_passport_record(grant, "grantId", "realm-device-grant-v1")
    require(grant["passportId"] == owner and grant["deviceId"] == issuer["deviceId"] and grant["devicePublicKeyHex"] == issuer["publicKeyHex"]
            and grant["deviceFingerprint"] == issuer["fingerprint"], "entity-owner-grant-invalid", 401)
    issued = integer(grant["issuedAt"])
    require(issued <= requested_at and (grant["expiresAt"] is None or requested_at < integer(grant["expiresAt"])), "entity-owner-grant-outside-window", 401)
    scopes = grant["scopes"]
    require(type(scopes) is list and all(type(scope) is str for scope in scopes) and scopes == sorted(set(scopes)) and OWNER_SCOPE in scopes, "entity-owner-grant-scope", 403)
    active = None
    for event in proof["passportLineage"]["events"]:
        if event["nextKey"] is not None and event["nextKey"]["activatedAt"] <= issued:
            active = event["nextKey"]
    require(active is not None and active["publicKeyHex"] == grant["issuer"]["publicKeyHex"], "entity-owner-grant-issuer-rotated", 401)
    return request, world


class EntityRegistry:
    def __init__(self, service):
        self.service = service
        secret = service.config.private_key.private_numbers().private_value.to_bytes(32, "big")
        # A key of the ledger's own for mint nonces: a host cannot predict a nonce, and the same request always gets the same one.
        self._nonce_key = hashlib.sha256(b"particle-entity.mint-nonce-key\0" + secret).digest()

    def handler(self, action):
        return {"entity.register": self.register, "entity.transfer": self.transfer, "entity.anchor": self.anchor, "entity.lock": self.lock,
                "entity.accept": self.accept, "entity.reject": self.reject, "entity.reclaim": self.reclaim, "entity.recover": self.recover, "entity.retire": self.retire,
                "entity.status": self.status, "entity.history": self.history, "entity.hold": self.hold, "entity.attend": self.attend,
                "entity.forfeit": self.forfeit, "entity.fork": self.fork}.get(action)

    # --- storage -------------------------------------------------------------------------------------------

    def _row(self, db, entity):
        row = db.execute("SELECT * FROM entity_records WHERE entity_id=?", (entity_id(entity),)).fetchone()
        require(row is not None, "entity-not-registered", 404)
        return row

    def _sequence(self, db):
        return db.execute("SELECT COALESCE(MAX(sequence),0) FROM entity_transactions").fetchone()[0]

    def _view(self, row):
        """The ledger's facts about one entity, as receipts and status records carry them."""
        return {"entityId": row["entity_id"], "version": row["version"], "ownerPassportId": row["owner"], "homeWorldId": row["home_world"],
                "hostWorldId": row["host_world"], "hostOwnerPassportId": row["host_owner"], "status": row["status"],
                "headEventId": row["head_event_id"], "headSequence": row["head_sequence"], "lock": json.loads(row["lock"]) if row["lock"] else None}

    def _commit(self, db, row, kind, changes, reference, now, *, previous_owner=None, mint=None, insert=False):
        """Write one change and its signed receipt. `row` is the record before the change (or the new record's fields)."""
        sequence = self._sequence(db) + 1
        record = {**{key: row[key] for key in ("entity_id", "mint_proposal_id", "owner", "home_world", "host_world", "host_owner", "status", "version", "head_event_id", "head_sequence", "lock")}, **changes}
        if not insert:
            record["version"] = row["version"] + 1
        body = {"format": RECEIPT_FORMAT, "ledgerId": self.service.ledger_id, "networkId": self.service.config.network_id, "sequence": sequence, "kind": kind,
                "reference": digest_id(reference), **self._view(record), "previousOwnerPassportId": previous_owner, "mint": mint, "createdAt": now}
        body["transactionId"] = content_id(body, "particle-entity.transaction", RECEIPT_FORMAT)
        receipt = self.service._signed_record(body, "particle-entity.receipt.signature")
        values = (record["owner"], record["host_world"], record["host_owner"], record["status"], record["version"], record["head_event_id"], record["head_sequence"], record["lock"], sequence)
        if insert:
            db.execute("INSERT INTO entity_records(owner,host_world,host_owner,status,version,head_event_id,head_sequence,lock,updated_sequence,entity_id,mint_proposal_id,home_world) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                       (*values, record["entity_id"], record["mint_proposal_id"], record["home_world"]))
        else:
            # The version check makes every change single-spend: two writers that read the same record cannot both win.
            changed = db.execute("UPDATE entity_records SET owner=?,host_world=?,host_owner=?,status=?,version=?,head_event_id=?,head_sequence=?,lock=?,updated_sequence=? WHERE entity_id=? AND version=?",
                                 (*values, record["entity_id"], row["version"])).rowcount
            require(changed == 1, "entity-version-conflict", 409)
        db.execute("INSERT INTO entity_transactions(sequence,transaction_id,entity_id,kind,created_at,receipt) VALUES (?,?,?,?,?,?)",
                   (sequence, body["transactionId"], record["entity_id"], kind, now, canonical(receipt)))
        return receipt

    def _attending(self, db, host, now):
        self._standing(db, host)
        db.execute("INSERT INTO entity_hosts VALUES (?,?) ON CONFLICT(host_owner) DO UPDATE SET attended_at=excluded.attended_at", (host, now))

    def _arriving(self, db, row):
        """The accept this entity's new host has not yet answered with an anchor, or None. Read from the receipts, which are the record."""
        arrival = db.execute(
            "SELECT sequence, kind, created_at FROM entity_transactions WHERE entity_id=? "
            "AND kind IN ('entity.accept','entity.anchor','entity.recover') ORDER BY sequence DESC LIMIT 1",
            (row["entity_id"],),
        ).fetchone()
        if arrival is None or arrival["kind"] != "entity.accept":
            return None
        lock = db.execute(
            "SELECT receipt FROM entity_transactions WHERE entity_id=? AND sequence<? "
            "AND kind='entity.lock' ORDER BY sequence DESC LIMIT 1",
            (row["entity_id"], arrival["sequence"]),
        ).fetchone()
        require(lock is not None, "entity-arrival-lock-missing", 503)
        origin = json.loads(lock["receipt"])["body"]
        return {"acceptedAt": arrival["created_at"], "fromWorldId": origin["hostWorldId"], "fromOwnerPassportId": origin["hostOwnerPassportId"]}

    def _settled(self, db, row):
        require(self._arriving(db, row) is None, "entity-arriving", 409)

    def _expect(self, row, payload):
        require(integer(payload["expectedVersion"], 1) == row["version"], "entity-version-conflict", 409)

    # --- actions -------------------------------------------------------------------------------------------

    def register(self, db, payload, identity, reference, now):
        exact(payload, {"ownerRequest", "ownerIdentity"})
        host = identity["passportId"]
        request, world = verify_owner_mint_request(payload["ownerRequest"], payload["ownerIdentity"], host, now)
        proposal = request["requestId"]
        self._attending(db, host, now)
        require(db.execute("SELECT 1 FROM entity_records WHERE mint_proposal_id=?", (proposal,)).fetchone() is None, "entity-already-registered", 409)
        material = {"ledgerId": self.service.ledger_id, "mintProposalId": proposal, "ownerCommitment": request["body"]["ownerCommitment"], "worldId": world}
        nonce = hmac.new(self._nonce_key, signing_bytes(material, "particle-entity.mint-nonce", "particle-entity-mint-nonce-v1"), hashlib.sha256).hexdigest()
        entity = derived_entity_id(proposal, mint_seed(proposal, request["body"]["ownerCommitment"], nonce))
        record = {"entity_id": entity, "mint_proposal_id": proposal, "owner": request["ownerPassportId"], "home_world": world, "host_world": world, "host_owner": host,
                  "status": "active", "version": 1, "head_event_id": None, "head_sequence": -1, "lock": None}
        receipt = self._commit(db, record, "entity.register", {}, reference, now, mint={"mintProposalId": proposal, "authorityNonce": nonce}, insert=True)
        return {"entityId": entity, "receipt": receipt}

    def transfer(self, db, payload, identity, reference, now):
        exact(payload, {"entityId", "toPassportId", "expectedVersion"})
        row = self._row(db, payload["entityId"])
        recipient = passport_id(payload["toPassportId"])
        require(row["owner"] == identity["passportId"], "entity-owner-required", 403)
        require(row["status"] == "active", "entity-not-active", 409)
        require(recipient != row["owner"], "entity-transfer-to-owner")
        self._expect(row, payload)
        self._settled(db, row)
        return {"receipt": self._commit(db, row, "entity.transfer", {"owner": recipient}, reference, now, previous_owner=row["owner"])}

    def anchor(self, db, payload, identity, reference, now):
        exact(payload, {"entityId", "headEventId", "headSequence"})
        row = self._row(db, payload["entityId"])
        require(row["host_owner"] == identity["passportId"], "entity-host-required", 403)
        require(row["status"] != "retired", "entity-retired", 409)
        self._attending(db, identity["passportId"], now)
        head, sequence = digest_id(payload["headEventId"]), integer(payload["headSequence"])
        # One event per place in a history: a second, different event at a place the host already anchored is a rewrite.
        require(not (sequence == row["head_sequence"] and head != row["head_event_id"]), "entity-head-conflict", 409)
        require(sequence > row["head_sequence"], "entity-head-not-newer", 409)
        return {"receipt": self._commit(db, row, "entity.anchor", {"head_event_id": head, "head_sequence": sequence}, reference, now)}

    def lock(self, db, payload, identity, reference, now):
        exact(payload, {"entityId", "destinationWorld", "deadlineAt", "expectedVersion"})
        row = self._row(db, payload["entityId"])
        require(row["owner"] == identity["passportId"], "entity-owner-required", 403)
        require(row["status"] == "active", "entity-not-active", 409)
        self._expect(row, payload)
        self._settled(db, row)
        destination = world_id(payload["destinationWorld"])
        require(destination != row["host_world"], "entity-lock-to-host")
        require(not self._rejected(db, payload["destinationWorld"]["ownerPassportId"]), "entity-destination-rejected", 409)
        deadline = integer(payload["deadlineAt"])
        require(now < deadline <= now + MAX_LOCK_MS, "entity-lock-deadline-invalid")
        lock = {"destinationWorldId": destination, "destinationOwnerPassportId": payload["destinationWorld"]["ownerPassportId"], "deadlineAt": deadline}
        return {"receipt": self._commit(db, row, "entity.lock", {"status": "locked", "lock": canonical(lock)}, reference, now)}

    def _locked(self, db, payload):
        exact(payload, {"entityId"})
        row = self._row(db, payload["entityId"])
        require(row["status"] == "locked" and row["lock"], "entity-not-locked", 409)
        return row, json.loads(row["lock"])

    def accept(self, db, payload, identity, reference, now):
        row, lock = self._locked(db, payload)
        require(lock["destinationOwnerPassportId"] == identity["passportId"], "entity-destination-host-required", 403)
        self._attending(db, identity["passportId"], now)
        return {"receipt": self._commit(db, row, "entity.accept", {"status": "active", "lock": None, "host_world": lock["destinationWorldId"],
                                                                  "host_owner": lock["destinationOwnerPassportId"]}, reference, now)}

    def reject(self, db, payload, identity, reference, now):
        row, lock = self._locked(db, payload)
        require(lock["destinationOwnerPassportId"] == identity["passportId"], "entity-destination-host-required", 403)
        return {"receipt": self._commit(db, row, "entity.reject", {"status": "active", "lock": None}, reference, now)}

    def reclaim(self, db, payload, identity, reference, now):
        row, lock = self._locked(db, payload)
        require(row["owner"] == identity["passportId"], "entity-owner-required", 403)
        # The deadline is read on the ledger's own clock; no party's clock can open or close it.
        require(now >= lock["deadlineAt"], "entity-lock-not-expired", 409)
        return {"receipt": self._commit(db, row, "entity.reclaim", {"status": "active", "lock": None}, reference, now)}

    def recover(self, db, payload, identity, reference, now):
        exact(payload, {"entityId"})
        row = self._row(db, payload["entityId"])
        require(row["owner"] == identity["passportId"], "entity-owner-required", 403)
        arriving = self._arriving(db, row) if row["status"] == "active" else None
        require(arriving is not None, "entity-not-arriving", 409)
        # Read on the ledger's own clock, like a lock's deadline. Nobody waits for a host the ledger no longer hears.
        require(now >= arriving["acceptedAt"] + ARRIVAL_ANCHOR_MS or self._rejected(db, row["host_owner"]), "entity-arrival-not-overdue", 409)
        return {"receipt": self._commit(db, row, "entity.recover", {"host_world": arriving["fromWorldId"], "host_owner": arriving["fromOwnerPassportId"]}, reference, now)}

    def attend(self, db, payload, identity, reference, now):
        exact(payload, set())
        self._attending(db, identity["passportId"], now)
        return {"hostOwnerPassportId": identity["passportId"], "attendedAt": now}

    def hold(self, db, payload, identity, reference, now):
        exact(payload, {"entityId", "headEventId", "headSequence"})
        row = self._row(db, payload["entityId"])
        require(row["owner"] == identity["passportId"], "entity-owner-required", 403)
        require(row["status"] != "retired", "entity-retired", 409)
        # An owner can only say it holds the event the ledger has anchored: that is the history a forfeit would return to.
        require(row["head_event_id"] is not None and digest_id(payload["headEventId"]) == row["head_event_id"] and integer(payload["headSequence"]) == row["head_sequence"],
                "entity-head-mismatch", 409)
        return {"receipt": self._commit(db, row, "entity.hold", {}, reference, now)}

    def forfeit(self, db, payload, identity, reference, now):
        exact(payload, {"entityId"})
        row = self._row(db, payload["entityId"])
        require(row["owner"] == identity["passportId"], "entity-owner-required", 403)
        require(row["status"] == "active", "entity-not-active", 409)
        self._settled(db, row)
        attended = db.execute("SELECT attended_at FROM entity_hosts WHERE host_owner=?", (row["host_owner"],)).fetchone()
        require(now >= (attended[0] if attended else 0) + HOST_SILENCE_MS or self._rejected(db, row["host_owner"]), "entity-host-attending", 409)
        holds = db.execute("SELECT receipt FROM entity_transactions WHERE entity_id=? AND kind='entity.hold' ORDER BY sequence DESC LIMIT 1", (row["entity_id"],)).fetchone()
        held = json.loads(holds[0])["body"] if holds else None
        require(held is not None and held["ownerPassportId"] == row["owner"], "entity-never-held", 409)
        require(held["headEventId"] != row["head_event_id"], "entity-head-held", 409)
        # Everything the silent host anchored after this event is given up: the next host continues from here.
        return {"receipt": self._commit(db, row, "entity.forfeit", {"head_event_id": held["headEventId"], "head_sequence": held["headSequence"]}, reference, now)}

    # --- a host that anchored two histories ----------------------------------------------------------------

    def _rejected(self, db, host):
        return db.execute("SELECT 1 FROM entity_host_faults WHERE host_owner=?", (host,)).fetchone() is not None

    def _standing(self, db, host):
        """A host that anchored two histories of one entity is not heard again."""
        require(not self._rejected(db, host), "entity-host-rejected", 403)

    def _run(self, events, entity):
        """One linked run of an entity's events. Each id is the hash of its event, so the last id commits to the whole run."""
        require(type(events) is list and 1 <= len(events) <= FORK_MAX_RUN, "entity-fork-proof-invalid")
        previous = None
        for event in events:
            require(type(event) is dict and event.get("format") == EVENT_FORMAT and event.get("entityId") == entity, "entity-fork-proof-invalid")
            sequence = integer(event.get("sequence"), 1)
            unsigned = {key: value for key, value in event.items() if key not in ("eventId", "signatureHex")}
            require(digest_id(event.get("eventId")) == content_id(unsigned, "realm-network.entity.event", EVENT_FORMAT), "entity-fork-proof-invalid")
            require(previous is None or (sequence == previous["sequence"] + 1 and event.get("previousEventId") == previous["eventId"]), "entity-fork-proof-invalid")
            previous = event
        return events[0], events[-1]

    def fork(self, db, payload, identity, reference, now):
        """Anyone who holds two histories of one entity that the same host anchored shows them, and the ledger stops hearing that host.

        The ledger reads no signature here. It anchored both last events itself, for one host, and the hashes tie each run to its last event."""
        exact(payload, {"entityId", "first", "second"})
        row = self._row(db, payload["entityId"])
        (left, left_head), (right, right_head) = self._run(payload["first"], row["entity_id"]), self._run(payload["second"], row["entity_id"])
        require(left["sequence"] == right["sequence"] and left.get("previousEventId") == right.get("previousEventId") and left["eventId"] != right["eventId"], "entity-fork-proof-invalid")
        parent, place = digest_id(left["previousEventId"]), left["sequence"]
        rows = db.execute("SELECT sequence,kind,receipt FROM entity_transactions WHERE entity_id=? ORDER BY sequence", (row["entity_id"],)).fetchall()
        receipts = [(item["sequence"], item["kind"], json.loads(item["receipt"])["body"]) for item in rows]

        def anchored(head):
            return next(((sequence, body) for sequence, kind, body in receipts
                         if kind == "entity.anchor" and body["headEventId"] == head["eventId"] and body["headSequence"] == head["sequence"]), None)

        first, second = anchored(left_head), anchored(right_head)
        require(first is not None and second is not None, "entity-fork-not-anchored", 409)
        host = first[1]["hostOwnerPassportId"]
        require(second[1]["hostOwnerPassportId"] == host, "entity-fork-hosts-differ", 409)
        # A forfeit gives up what a silent host anchored. A history written after it, from the event it went back to, is not a fork.
        low, high = sorted((first[0], second[0]))
        require(not any(low < sequence < high and kind in ("entity.forfeit", "entity.fork") and body["headSequence"] < place for sequence, kind, body in receipts),
                "entity-fork-forfeited", 409)
        known = self._rejected(db, host)
        rewind = row["host_owner"] == host and row["status"] != "retired" and row["head_sequence"] >= place
        require(rewind or not known, "entity-fork-already-proved", 409)
        # The entity goes back to the last event both histories share. Its owner can lock it for another world from there.
        receipt = self._commit(db, row, "entity.fork", {"head_event_id": parent, "head_sequence": place - 1} if rewind else {}, reference, now)
        db.execute("INSERT OR IGNORE INTO entity_host_faults VALUES (?,?,?,?)", (host, now, row["entity_id"], receipt["body"]["transactionId"]))
        return {"receipt": receipt, "rejectedHostPassportId": host, "forkedAtSequence": place}

    def retire(self, db, payload, identity, reference, now):
        exact(payload, {"entityId", "expectedVersion"})
        row = self._row(db, payload["entityId"])
        require(row["owner"] == identity["passportId"], "entity-owner-required", 403)
        require(row["status"] == "active", "entity-not-active", 409)
        self._expect(row, payload)
        self._settled(db, row)
        return {"receipt": self._commit(db, row, "entity.retire", {"status": "retired"}, reference, now)}

    def status(self, db, payload, identity, reference, now):
        exact(payload, {"entityId"})
        row = self._row(db, payload["entityId"])
        body = {"format": STATUS_FORMAT, "ledgerId": self.service.ledger_id, "networkId": self.service.config.network_id,
                "ledgerSequence": self._sequence(db), **self._view(row), "issuedAt": now}
        return {"status": self.service._signed_record(body, "particle-entity.status.signature")}

    def history(self, db, payload, identity, reference, now):
        """The receipts of an entity's changes after a version, oldest first. A host that was not the caller of a change reads its receipt here."""
        exact(payload, {"entityId", "sinceVersion"})
        row = self._row(db, payload["entityId"])
        since = integer(payload["sinceVersion"])
        remaining = row["version"] - since
        if remaining <= 0:
            return {"receipts": []}
        count = min(64, remaining)
        # _commit writes one receipt per entity version in the same transaction.
        # Walk the existing (entity_id, sequence) index from the nearer end.
        tail = remaining - count
        newest_first = tail < since
        direction, offset = ("DESC", tail) if newest_first else ("ASC", since)
        rows = db.execute(
            f"SELECT receipt FROM entity_transactions WHERE entity_id=? ORDER BY sequence {direction} LIMIT ? OFFSET ?",
            (row["entity_id"], count, offset),
        ).fetchall()
        if newest_first:
            rows.reverse()
        receipts = [json.loads(item["receipt"]) for item in rows]
        require(len(receipts) == count and all(item["body"]["version"] == version
                for version, item in enumerate(receipts, since + 1)), "entity-history-version-gap", 503)
        return {"receipts": receipts}


def ledger_public_manifest(service):
    """What a verifier needs to recognise this ledger's receipts: the genesis manifest its id is the hash of."""
    manifest = json.loads(canonical(service.genesis_manifest))
    require(content_id(manifest, "particle-currency.ledger", "particle-currency-ledger-v1") == service.ledger_id
            and manifest["servicePublicKeyHex"] == public_key_hex(service.config.private_key), "ledger-manifest-invalid", 503)
    return manifest

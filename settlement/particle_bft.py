# SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha
"""Four-validator Tendermint-style consensus, with a durable signing journal.

This is a synchronous actor. Its caller serializes *all* methods on the same
thread as the executor's SQLite connection. Returned messages may be sent only
after the method returns: every local signature and lock transition has then
been committed. A finalized block, its financial transitions, proof material
and next-height journal commit in the executor's single SQLite transaction.

Membership is fixed by the explicitly approved genesis in this version. Three
distinct validators are required; a timeout never authorizes a unilateral
financial transition. Round changes retain locks, and a different locked value
can receive a prevote only with a newer/equal-round three-prevote certificate.
"""
from __future__ import annotations

import hashlib
import json
import time

from cryptography.hazmat.primitives import serialization

from .contracts import MAX_RECOVERY_BYTES, SettlementError, digest_id, exact, integer, require
from .particle_finality import (GENESIS_FORMAT, HEADER_FORMAT, PROTOCOL, b64,
    genesis_hash, header_hash, merkle_hash, result_bytes, sign_message,
    validate_block, validate_genesis, verify_certificate, verify_message,
    verify_votes)
from .quorum_wire import canonical_packet, parse_packet
from .storage_budget import RECOVERY_ACTIONS


STATE_FORMAT = "particle-bft-journal-v1"
STATE_BYTES = 16 * 1024 * 1024
VOTE_FORMAT = "particle-bft-vote-v1"
PROPOSAL_FORMAT = "particle-bft-proposal-v1"
MAX_ROUND = 2**53 - 2
EMPTY_HASH = "sha256:256:" + merkle_hash([]).hex()


def _copy(value):
    return json.loads(canonical_packet(value, maximum=STATE_BYTES))


class ParticleBFT:
    def __init__(self, executor, genesis, private_key, *, clock_ms=None,
                 monotonic=None, round_timeout=1.0):
        self.executor = executor
        self.db = executor.store.connection
        require(self.db is not None and executor.pending is None,
                "particle-bft-executor-not-ready", 503)
        self.genesis = _copy(validate_genesis(genesis))
        self.genesis_hash = genesis_hash(self.genesis)
        self.key = private_key
        self.validator = private_key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
        require(self.validator in self.genesis["validators"], "particle-bft-validator-unapproved", 403)
        require(executor.chain_id == genesis["chainId"]
                and executor.service.ledger_id == genesis["ledgerId"]
                and executor.configuration_hash == genesis["configurationHash"],
                "particle-bft-executor-context-invalid", 503)
        require(type(round_timeout) in (int, float) and 0.01 <= round_timeout <= 60,
                "particle-bft-round-timeout-invalid")
        self.clock_ms = clock_ms or (lambda: time.time_ns() // 1_000_000)
        self.monotonic = monotonic or time.monotonic
        self.round_timeout = round_timeout
        self.halted = False
        self._out = []
        self.revision = 0
        self._create_or_load()
        self.deadline = self.monotonic() + self._timeout()

    def _fresh(self, height, last_vote=None, last_proposal=None):
        return {"format": STATE_FORMAT, "height": height, "round": 0, "step": "propose",
                "lockedRound": -1, "lockedBlock": None, "lockedProof": [],
                "validRound": -1, "validBlock": None, "validProof": [],
                "proposal": None, "votes": {"prevote": {}, "precommit": {}},
                "own": {}, "future": {}, "lastVote": last_vote, "lastProposal": last_proposal}

    def _create_or_load(self):
        self.executor.store.admit(True)
        self.db.execute("BEGIN IMMEDIATE")
        try:
            native_tables = {row[0] for row in self.db.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name IN ('bft_meta','bft_blocks','bft_results')")}
            require(not native_tables or native_tables == {"bft_meta", "bft_blocks", "bft_results"},
                    "particle-bft-journal-incomplete", 503)
            self.db.execute("""CREATE TABLE IF NOT EXISTS bft_meta (
                singleton INTEGER PRIMARY KEY CHECK(singleton=1), genesis_hash TEXT NOT NULL,
                validator TEXT NOT NULL, revision INTEGER NOT NULL, state TEXT NOT NULL, digest TEXT NOT NULL)""")
            self.db.execute("""CREATE TABLE IF NOT EXISTS bft_blocks (
                height INTEGER PRIMARY KEY, block_id TEXT NOT NULL UNIQUE, block TEXT NOT NULL,
                certificate TEXT NOT NULL, app_hash TEXT NOT NULL, results_hash TEXT NOT NULL, time_ms INTEGER NOT NULL)""")
            self.db.execute("""CREATE TABLE IF NOT EXISTS bft_results (
                height INTEGER NOT NULL REFERENCES bft_blocks(height), position INTEGER NOT NULL,
                tx_hash TEXT NOT NULL, transaction_bytes BLOB NOT NULL, execution TEXT NOT NULL,
                PRIMARY KEY(height,position))""")
            self.db.execute("CREATE INDEX IF NOT EXISTS bft_results_by_transaction ON bft_results(tx_hash,height DESC)")
            row = self.db.execute("SELECT * FROM bft_meta WHERE singleton=1").fetchone()
            height = self.executor.info()["height"]
            if row is None:
                require(not native_tables, "particle-bft-signing-journal-missing", 503)
                require(height == 0 and not self.db.execute("SELECT 1 FROM bft_blocks LIMIT 1").fetchone(),
                        "particle-bft-explicit-migration-required", 503)
                require("sha256:256:" + self.executor.info()["appHash"].hex() == self.genesis["initialAppHash"],
                        "particle-bft-genesis-state-invalid", 503)
                self.state = self._fresh(1)
                encoded = canonical_packet(self.state, maximum=STATE_BYTES)
                self.db.execute("INSERT INTO bft_meta VALUES (1,?,?,?,?,?)", (self.genesis_hash,
                    self.validator, 0, encoded, hashlib.sha256(encoded.encode()).hexdigest()))
            else:
                require(row["genesis_hash"] == self.genesis_hash and row["validator"] == self.validator
                        and hashlib.sha256(row["state"].encode()).hexdigest() == row["digest"],
                        "particle-bft-journal-context-invalid", 503)
                self.revision = row["revision"]
                integer(self.revision, 0)
                self.state = parse_packet(row["state"], maximum=STATE_BYTES)
                self._validate_state(height)
            self.db.commit()
        except BaseException:
            self.db.rollback()
            self.halted = True
            raise

    def _validate_state(self, height):
        state = self.state
        require(type(state) is dict and set(state) == set(self._fresh(1))
                and state["format"] == STATE_FORMAT and state["height"] == height + 1,
                "particle-bft-journal-height-invalid", 503)
        integer(state["height"], 1)
        integer(state["round"], 0, MAX_ROUND)
        require(state["step"] in ("propose", "prevote", "precommit")
                and type(state["own"]) is dict and set(state["own"]) <= {"proposal", "prevote", "precommit"}
                and type(state["future"]) is dict and len(state["future"]) <= 4
                and type(state["votes"]) is dict and set(state["votes"]) == {"prevote", "precommit"},
                "particle-bft-journal-shape-invalid", 503)
        if height:
            row = self.db.execute("SELECT * FROM bft_blocks WHERE height=?", (height,)).fetchone()
            committed = self.db.execute("SELECT * FROM quorum_commit WHERE singleton=1").fetchone()
            require(row is not None and row["app_hash"] == "sha256:256:" + self.executor.info()["appHash"].hex(),
                    "particle-bft-journal-state-mismatch", 503)
            block = parse_packet(row["block"])
            validate_block(block, self.genesis)
            verify_certificate(block["header"], parse_packet(row["certificate"]), self.genesis)
            require(header_hash(block["header"]) == row["block_id"]
                    and committed["block_hash"] == row["block_id"][11:]
                    and committed["block_time"] == row["time_ms"] == block["header"]["timeMs"]
                    and committed["config_hash"] == self.genesis["configurationHash"]
                    and len(self.results(height)) == block["header"]["transactionCount"]
                    and "sha256:256:" + merkle_hash([result_bytes(value) for value in self.results(height)]).hex() == row["results_hash"],
                    "particle-bft-journal-results-mismatch", 503)
        for prefix in ("locked", "valid"):
            round = state[prefix + "Round"]
            integer(round, -1, state["round"])
            block = state[prefix + "Block"]
            if round == -1:
                require(block is None and state[prefix + "Proof"] == [], "particle-bft-journal-lock-invalid", 503)
            else:
                self._validate_block(block, check_clock=False)
                verify_votes(state[prefix + "Proof"], self.genesis, state["height"], round,
                             "prevote", header_hash(block["header"]))
        for step, votes in state["votes"].items():
            require(type(votes) is dict and len(votes) <= 4, "particle-bft-journal-votes-invalid", 503)
            for key, envelope in votes.items():
                body = self._validate_vote(envelope)
                require(key == body["validator"] and body["height"] == state["height"]
                        and body["round"] == state["round"] and body["step"] == step,
                        "particle-bft-journal-votes-invalid", 503)
            require(self.validator not in votes or votes[self.validator] == state["own"].get(step),
                    "particle-bft-journal-own-vote-invalid", 503)
        for key, envelope in state["future"].items():
            body = self._validate_vote(envelope)
            require(key == body["validator"] and body["height"] == state["height"]
                    and body["round"] > state["round"], "particle-bft-journal-future-vote-invalid", 503)
        if state["proposal"] is not None:
            body = verify_message(state["proposal"], self.genesis, PROPOSAL_FORMAT)
            self._validate_proposal(body, check_clock=False)
            require(body["height"] == state["height"] and body["round"] == state["round"],
                    "particle-bft-journal-proposal-invalid", 503)
        for kind, envelope in state["own"].items():
            if kind == "proposal":
                body = verify_message(envelope, self.genesis, PROPOSAL_FORMAT)
                self._validate_proposal(body, check_clock=False)
            else:
                body = self._validate_vote(envelope)
            require(body["validator"] == self.validator and body["height"] == state["height"]
                    and body["round"] == state["round"], "particle-bft-journal-own-vote-invalid", 503)
            if kind != "proposal":
                require(body["step"] == kind and state["votes"][kind].get(self.validator) == envelope,
                        "particle-bft-journal-own-vote-invalid", 503)
        for field in ("lastVote", "lastProposal"):
            if state[field] is not None:
                if field == "lastVote":
                    body = self._validate_vote(state[field])
                    kind = body["step"]
                else:
                    body = verify_message(state[field], self.genesis, PROPOSAL_FORMAT)
                    self._validate_proposal(body, check_clock=False, historical=True)
                    kind = "proposal"
                require(body["validator"] == self.validator
                        and (body["height"], body["round"]) <= (state["height"], state["round"]),
                        "particle-bft-journal-signing-invalid", 503)
                if (body["height"], body["round"]) == (state["height"], state["round"]):
                    require(state["own"].get(kind) == state[field], "particle-bft-journal-signing-invalid", 503)
        own_vote = state["own"].get("precommit", state["own"].get("prevote"))
        require(own_vote is None or (state["lastVote"] == own_vote and
                (state["step"] == "precommit" or state["step"] == own_vote["body"]["step"])),
                "particle-bft-journal-signing-invalid", 503)
        require("proposal" not in state["own"] or state["lastProposal"] == state["own"]["proposal"],
                "particle-bft-journal-signing-invalid", 503)

    def _ready(self):
        require(not self.halted, "particle-bft-halted", 503)
        require(self.executor.pending is None, "particle-bft-executor-busy", 503)

    def _write_state(self):
        encoded = canonical_packet(self.state, maximum=STATE_BYTES)
        changed = self.db.execute("""UPDATE bft_meta SET revision=revision+1,state=?,digest=?
            WHERE singleton=1 AND revision=? AND genesis_hash=? AND validator=?""",
            (encoded, hashlib.sha256(encoded.encode()).hexdigest(), self.revision, self.genesis_hash, self.validator)).rowcount
        require(changed == 1, "particle-bft-concurrent-writer", 503)

    def _persist(self, *, recovery=True):
        try:
            self.executor.store.admit(recovery)
            self.db.execute("BEGIN IMMEDIATE")
            self._write_state()
            self.db.commit()
            self.revision += 1
        except BaseException:
            self.db.rollback()
            self.halted = True
            raise

    def _context(self):
        return {"chainId": self.genesis["chainId"], "genesisHash": self.genesis_hash}

    def _timeout(self):
        # Increasing round durations eventually exceed an unknown finite network
        # delay. tick() never blocks for this duration or allocates per round.
        return self.round_timeout * (self.state["round"] + 1)

    def proposer(self, height=None, round=None):
        return self.genesis["validators"][((height or self.state["height"]) - 1
            + (self.state["round"] if round is None else round)) % 4]

    def status(self):
        return {"protocol": PROTOCOL, "validator": self.validator, "genesisHash": self.genesis_hash,
                "height": self.state["height"], "committedHeight": self.state["height"] - 1,
                "round": self.state["round"], "step": self.state["step"],
                "lockedRound": self.state["lockedRound"], "halted": self.halted,
                "canPropose": not self.halted and self.state["step"] == "propose"
                    and self.proposer() == self.validator and "proposal" not in self.state["own"]}

    def pending_messages(self):
        self._ready()
        return _copy([self.state["own"][step] for step in ("proposal", "prevote", "precommit")
                      if step in self.state["own"]])

    def _parent(self):
        height = self.state["height"] - 1
        if not height:
            return self.genesis_hash, self.genesis["initialAppHash"], EMPTY_HASH, self.genesis["genesisTimeMs"]
        row = self.db.execute("SELECT * FROM bft_blocks WHERE height=?", (height,)).fetchone()
        require(row is not None, "particle-bft-parent-missing", 503)
        return row["block_id"], row["app_hash"], row["results_hash"], row["time_ms"]

    def _validate_block(self, block, *, check_clock):
        raw = validate_block(block, self.genesis)
        header = block["header"]
        parent, app_hash, results_hash, time_ms = self._parent()
        require(header["height"] == self.state["height"] and header["parentHash"] == parent
                and header["parentAppHash"] == app_hash and header["parentResultsHash"] == results_hash
                and header["timeMs"] > time_ms, "particle-bft-block-parent-invalid", 409)
        if check_clock:
            require(header["timeMs"] <= self.clock_ms() + 30000, "particle-bft-block-future", 409)
        for transaction in raw:
            self.executor.check(transaction, header["timeMs"])
        return raw

    def _admit_block(self, raw, *, already_admitted=False):
        # Only true recovery commands and the empty block needed to confirm a
        # previous execution may use monetary recovery headroom. Queries such
        # as wallet.snapshot still generate history and are ordinary work.
        if raw:
            recovery = all(json.loads(value)["body"]["action"] in RECOVERY_ACTIONS for value in raw)
        else:
            parent = self.block(self.state["height"] - 1) if self.state["height"] > 1 else None
            recovery = parent is not None and parent["block"]["header"]["transactionCount"] > 0
        self.executor.store.admit(recovery or already_admitted)
        if not recovery and not already_admitted:
            page_size = self.db.execute("PRAGMA page_size").fetchone()[0]
            maximum = self.db.execute("PRAGMA max_page_count").fetchone()[0]
            occupied = (self.db.execute("PRAGMA page_count").fetchone()[0]
                        - self.db.execute("PRAGMA freelist_count").fetchone()[0])
            # Reserve a complete worst-case result archive *before voting*,
            # including JSON/base64, SQLite overflow/index pages and one bounded
            # replacement of the signing journal. The actor is the sole admitted
            # writer; the durable metadata CAS fences competing actors.
            result_bound = 4 * ((MAX_RECOVERY_BYTES + 2) // 3) + 65536
            archive_bound = sum(map(len, raw)) + len(raw) * result_bound + 2097152
            peak = 2 * STATE_BYTES + 4 * archive_bound
            require((maximum - occupied) * page_size >= peak,
                    "particle-bft-ordinary-history-capacity", 503)
        return recovery

    def _validate_vote(self, envelope):
        body = verify_message(envelope, self.genesis, VOTE_FORMAT)
        exact(body, {"format", "chainId", "genesisHash", "height", "round", "step", "blockId", "validator"})
        integer(body["height"], 1); integer(body["round"], 0, MAX_ROUND)
        require(body["step"] in ("prevote", "precommit"), "particle-bft-vote-step-invalid")
        if body["blockId"] is not None:
            digest_id(body["blockId"])
        return body

    @staticmethod
    def _vote_position(body):
        return body["height"], body["round"], 0 if body["step"] == "prevote" else 1

    def _vote(self, step, block_id):
        if step in self.state["own"]:
            return  # Already journalled: never sign an alternative in this step.
        body = {"format": VOTE_FORMAT, **self._context(), "height": self.state["height"],
                "round": self.state["round"], "step": step, "blockId": block_id, "validator": self.validator}
        last = self.state["lastVote"]
        require(last is None or self._vote_position(body) > self._vote_position(last["body"]),
                "particle-bft-signing-regression", 503)
        envelope = sign_message(body, self.key)
        self.state["own"][step] = envelope
        self.state["votes"][step][self.validator] = envelope
        self.state["lastVote"] = envelope
        self.state["step"] = step
        self._persist()
        self.deadline = self.monotonic() + self._timeout()
        self._out.append(envelope)

    def _enter_round(self, round):
        require(self.state["round"] < round <= MAX_ROUND, "particle-bft-round-invalid")
        future = self.state["future"]
        self.state.update(round=round, step="propose", proposal=None,
                          votes={"prevote": {}, "precommit": {}}, own={}, future={})
        for validator, envelope in future.items():
            body = envelope["body"]
            if body["round"] == round:
                self.state["votes"][body["step"]][validator] = envelope
            elif body["round"] > round:
                self.state["future"][validator] = envelope
        self._persist()
        self.deadline = self.monotonic() + self._timeout()

    def _known_block(self, block_id):
        proposal = self.state["proposal"]
        candidates = [proposal["body"]["block"] if proposal else None,
                      self.state["lockedBlock"], self.state["validBlock"]]
        return next((block for block in candidates if block is not None and header_hash(block["header"]) == block_id), None)

    def _evaluate(self):
        # There are only four votes per phase. A local precommit may create a
        # commit quorum immediately, so inspect precommits after prevotes.
        prevotes = self.state["votes"]["prevote"]
        groups = {}
        for envelope in prevotes.values():
            groups.setdefault(envelope["body"]["blockId"], []).append(envelope)
        for block_id, votes in groups.items():
            if len(votes) < 3:
                continue
            if block_id is None:
                self._vote("precommit", None)
                continue
            block = self._known_block(block_id)
            if block is None:
                continue
            if self.state["validRound"] < self.state["round"]:
                self.state.update(validRound=self.state["round"], validBlock=block, validProof=votes)
                self._persist()
            if "precommit" not in self.state["own"]:
                # Persist lock and its evidence with the signed precommit.
                self.state.update(lockedRound=self.state["round"], lockedBlock=block, lockedProof=votes)
                self._vote("precommit", block_id)
        groups = {}
        for envelope in self.state["votes"]["precommit"].values():
            groups.setdefault(envelope["body"]["blockId"], []).append(envelope)
        for block_id, votes in groups.items():
            if block_id is not None and len(votes) >= 3:
                block = self._known_block(block_id)
                if block is not None:
                    self._commit(block, {"round": self.state["round"], "votes": votes})
                    return

    def propose(self, transactions, time_ms=None):
        self._ready(); self._out = []
        if not self.status()["canPropose"]:
            return []
        if self.state["validBlock"] is not None:
            block = self.state["validBlock"]
            valid_round, proof = self.state["validRound"], self.state["validProof"]
        else:
            parent, app_hash, results_hash, previous_time = self._parent()
            time_ms = max(previous_time + 1, self.clock_ms()) if time_ms is None else integer(time_ms)
            require(type(transactions) is list and all(type(value) is bytes for value in transactions), "particle-bft-transactions-invalid")
            block = {"header": {"format": HEADER_FORMAT, **self._context(), "ledgerId": self.genesis["ledgerId"],
                "height": self.state["height"], "timeMs": time_ms, "parentHash": parent,
                "parentAppHash": app_hash, "parentResultsHash": results_hash,
                "transactionsHash": "sha256:256:" + merkle_hash(transactions).hex(),
                "transactionCount": len(transactions)}, "transactions": [b64(value) for value in transactions]}
            valid_round, proof = -1, []
        raw = self._validate_block(block, check_clock=True)
        known = self._known_block(header_hash(block["header"])) is not None
        recovery = self._admit_block(raw, already_admitted=known)
        body = {"format": PROPOSAL_FORMAT, **self._context(), "height": self.state["height"],
                "round": self.state["round"], "validator": self.validator,
                "block": block, "validRound": valid_round, "validProof": proof}
        last = self.state["lastProposal"]
        require(last is None or (body["height"], body["round"]) > (last["body"]["height"], last["body"]["round"]),
                "particle-bft-proposal-regression", 503)
        envelope = sign_message(body, self.key)
        self.state["own"]["proposal"] = envelope
        self.state["lastProposal"] = envelope
        self._persist(recovery=recovery or known)
        self._out.append(envelope)
        self._accept_proposal(envelope, body, admitted=True)
        return _copy(self._out)

    def _validate_proposal(self, body, *, check_clock, historical=False):
        exact(body, {"format", "chainId", "genesisHash", "height", "round", "validator", "block", "validRound", "validProof"})
        integer(body["height"], 1); integer(body["round"], 0, MAX_ROUND)
        require(body["validator"] == self.proposer(body["height"], body["round"]), "particle-bft-proposer-invalid", 403)
        raw = (validate_block(body["block"], self.genesis) if historical else
               self._validate_block(body["block"], check_clock=check_clock))
        require(body["block"]["header"]["height"] == body["height"], "particle-bft-proposal-height-invalid")
        block_id = header_hash(body["block"]["header"])
        valid_round = integer(body["validRound"], -1, body["round"] - 1)
        if valid_round == -1:
            require(body["validProof"] == [], "particle-bft-proposal-proof-invalid")
        else:
            verify_votes(body["validProof"], self.genesis, body["height"], valid_round, "prevote", block_id)
        return raw, block_id, valid_round

    def _accept_proposal(self, envelope, body, *, admitted=False):
        exact(body, {"format", "chainId", "genesisHash", "height", "round", "validator", "block", "validRound", "validProof"})
        integer(body["height"], 1); integer(body["round"], 0, MAX_ROUND)
        require(body["validator"] == self.proposer(body["height"], body["round"]), "particle-bft-proposer-invalid", 403)
        if body["height"] != self.state["height"] or body["round"] != self.state["round"]:
            return
        raw, block_id, valid_round = self._validate_proposal(body, check_clock=True)
        existing = self.state["proposal"]
        if existing is not None:
            return  # A proposer's equivocation never replaces the accepted value.
        known = self._known_block(block_id) is not None
        recovery = self._admit_block(raw, already_admitted=known or admitted)
        self.state["proposal"] = _copy(envelope)
        self._persist(recovery=recovery or known)
        if self.state["step"] == "propose":
            locked = self.state["lockedBlock"]
            allowed = (locked is None or header_hash(locked["header"]) == block_id
                       or valid_round >= self.state["lockedRound"])
            self._vote("prevote", block_id if allowed else None)
        self._evaluate()

    def receive(self, envelope):
        self._ready(); self._out = []
        if type(envelope) is dict and set(envelope) == {"block", "certificate"}:
            return self.commit_from_peer(envelope["block"], envelope["certificate"])
        body = verify_message(envelope, self.genesis)
        if body.get("format") == PROPOSAL_FORMAT:
            self._accept_proposal(envelope, body)
        else:
            body = self._validate_vote(envelope)
            if body["height"] != self.state["height"] or body["round"] < self.state["round"]:
                return []
            if body["round"] > self.state["round"]:
                previous = self.state["future"].get(body["validator"])
                if previous is None or previous["body"]["round"] < body["round"]:
                    self.state["future"][body["validator"]] = _copy(envelope)
                    self._persist()
                rounds = sorted((value["body"]["round"] for value in self.state["future"].values()), reverse=True)
                # f+1 distinct authenticated validators prove an honest peer has
                # advanced. One Byzantine validator cannot move our round alone.
                if len(rounds) >= 2:
                    self._enter_round(rounds[1])
                    self._evaluate()
            else:
                votes = self.state["votes"][body["step"]]
                if body["validator"] not in votes:
                    votes[body["validator"]] = _copy(envelope)
                    self._persist()
                    self._evaluate()
        return _copy(self._out)

    def tick(self):
        self._ready(); self._out = []
        if self.monotonic() < self.deadline:
            return []
        if self.state["step"] == "propose":
            self._vote("prevote", None)
            self._evaluate()
        elif self.state["step"] == "prevote":
            self._vote("precommit", None)
            self._evaluate()
        else:
            self._enter_round(self.state["round"] + 1)
        return _copy(self._out)

    def _commit(self, block, certificate):
        raw = self._validate_block(block, check_clock=False)
        verify_certificate(block["header"], certificate, self.genesis)
        header, block_id = block["header"], header_hash(block["header"])
        try:
            recovery = self._admit_block(raw, already_admitted=self._known_block(block_id) is not None)
            result = self.executor.finalize(height=header["height"], block_hash=bytes.fromhex(block_id[11:]),
                time_ms=header["timeMs"], transactions=raw)
            # finalize() deliberately admits recovery for deterministic execution.
            # Reapply the ordinary physical page ceiling inside its transaction
            # before adding native archival rows. A local capacity failure rolls
            # back the entire block and halts this replica, never forks its result.
            if not self.executor.store.memory:
                self.executor.store.storage_budget.admit_open(self.db, recovery)
            rows = [{"code": value["code"], "data": b64(value["data"]),
                     "gas_wanted": value.get("gas_wanted", 0), "gas_used": value.get("gas_used", 0)}
                    for value in result["txResults"]]
            results_hash = "sha256:256:" + merkle_hash([result_bytes(value) for value in rows]).hex()
            self.db.execute("INSERT INTO bft_blocks VALUES (?,?,?,?,?,?,?)", (header["height"], block_id,
                canonical_packet(block), canonical_packet(certificate), "sha256:256:" + result["appHash"].hex(),
                results_hash, header["timeMs"]))
            for index, (transaction, value) in enumerate(zip(raw, rows)):
                self.db.execute("INSERT INTO bft_results VALUES (?,?,?,?,?)", (header["height"], index,
                    hashlib.sha256(transaction).hexdigest(), transaction, canonical_packet(value)))
            self.state = self._fresh(header["height"] + 1, self.state["lastVote"], self.state["lastProposal"])
            self._write_state()
            self.executor.commit()
            self.revision += 1
            self.deadline = self.monotonic() + self._timeout()
        except BaseException:
            self.executor.abort()
            self.halted = True
            raise
        self._out.append({"block": block, "certificate": certificate})

    def commit_from_peer(self, block, certificate):
        self._ready(); self._out = []
        validate_block(block, self.genesis)
        verify_certificate(block["header"], certificate, self.genesis)
        height, block_id = block["header"]["height"], header_hash(block["header"])
        if height < self.state["height"]:
            row = self.db.execute("SELECT block_id FROM bft_blocks WHERE height=?", (height,)).fetchone()
            require(row is not None and row[0] == block_id, "particle-bft-conflicting-commit", 409)
            return []
        require(height == self.state["height"], "particle-bft-sync-gap", 409)
        self._commit(_copy(block), _copy(certificate))
        return _copy(self._out)

    def block(self, height):
        integer(height, 1)
        row = self.db.execute("SELECT * FROM bft_blocks WHERE height=?", (height,)).fetchone()
        if row is None:
            return None
        return {"block": parse_packet(row["block"]), "certificate": parse_packet(row["certificate"]),
                "appHash": row["app_hash"], "resultsHash": row["results_hash"]}

    def results(self, height):
        integer(height, 1)
        return [parse_packet(row[0]) for row in self.db.execute("SELECT execution FROM bft_results WHERE height=? ORDER BY position", (height,))]

    def find_transaction(self, raw):
        require(type(raw) is bytes, "particle-bft-transaction-invalid")
        row = self.db.execute("""SELECT height,position FROM bft_results WHERE tx_hash=? AND transaction_bytes=?
            ORDER BY height DESC,position LIMIT 1""", (hashlib.sha256(raw).hexdigest(), raw)).fetchone()
        return {"height": row[0], "index": row[1]} if row else None

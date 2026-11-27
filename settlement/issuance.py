# SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha
"""Opt-in new money for verified work that the public paid for.

Nothing here runs unless the deployment sets an issuance policy. Jobs quoted
while it is set pin its id and a fee the payer sees on the quote; the fee is
destroyed when the job settles and returned with the rest if it is refunded.
What the payer pays each earner is never changed: everything below only
decides how the day's new money is shared.

When a day ends the service weighs every pinned job that settled in the
policy's currency that day:

* a payment counts at what the payer paid each earner;
* the n-th payment between the same two operators that day counts 1/sqrt(n);
* money that went round a loop between holders over the last week counts only
  for its net, so paying yourself back earns nothing;
* each payer counts by trust spread from known-real seed operators over the
  week's verified-job graph, so a group that only pays itself earns nothing;
* an earner's weight is multiplied by sqrt(distinct payers), up to 64.

The day's new money is the cap scaled by weighted demand against the
baseline, shared by score. Awards vest after `vestingMs` and are minted then,
unless the earner's operator failed a job or check since the day began.
Everything is integer arithmetic over ledger rows, so anyone holding the
ledger can recompute a day exactly.
"""
from __future__ import annotations

import json
import math

from .contracts import canonical, content_id, exact, identifier, integer, require, units
from .resource_schema import Migration, ColumnSpec
from .supply import EPOCH_MS, epoch_of

POLICY_FORMAT = "particle-issuance-policy-v1"
SUMMARY_FORMAT = "particle-issuance-epoch-v1"
LOOP_WINDOW_EPOCHS = 7
MAXIMUM_PAYERS = 64
SCALE = 10**6
TRUST_TOTAL = 10**18
# A payer holding a quarter of the trust a well-connected payer settles at counts in full.
TRUST_SLACK = 4
CATCH_UP_EPOCHS = 7
MINTS_PER_SWEEP = 128

ISSUANCE_MIGRATION = Migration(
    migration_id="0009_issuance",
    description="Closed issuance days with the reasons behind each award, and awards waiting to vest",
    statements=(
        "CREATE TABLE currency_issuance_epochs (epoch INTEGER PRIMARY KEY, asset TEXT NOT NULL, policy_id TEXT NOT NULL, summary TEXT NOT NULL, closed_at INTEGER NOT NULL)",
        "CREATE TABLE currency_issuance_awards (epoch INTEGER NOT NULL REFERENCES currency_issuance_epochs(epoch), owner TEXT NOT NULL, operator_id TEXT NOT NULL, asset TEXT NOT NULL, amount INTEGER NOT NULL CHECK(amount>0), vests_at INTEGER NOT NULL, state TEXT NOT NULL CHECK(state IN ('pending','minted','forfeited')), transaction_id TEXT, PRIMARY KEY(epoch,owner))",
        "CREATE INDEX currency_issuance_awards_due ON currency_issuance_awards(state,vests_at)",
    ),
    required_columns={"currency_issuance_awards": {"amount": ColumnSpec("INTEGER", not_null=True), "state": ColumnSpec("TEXT", not_null=True)}},
    required_unique_keys={"currency_issuance_awards": (("epoch", "owner"),)},
)


def validate_issuance(policy, operators, asset_ids):
    exact(policy, {"format", "assetId", "maximumPerEpoch", "baselineWeight", "feeBps", "vestingMs", "seedOperatorIds"})
    require(policy["format"] == POLICY_FORMAT, "issuance-policy-format")
    require(identifier(policy["assetId"]) in asset_ids, "issuance-asset-unknown")
    units(policy["maximumPerEpoch"]); units(policy["baselineWeight"])
    integer(policy["feeBps"], 0, 5000)
    integer(policy["vestingMs"], 0, 30 * EPOCH_MS)
    seeds, admitted = policy["seedOperatorIds"], {item["operatorId"] for item in operators}
    require(type(seeds) is list and 1 <= len(seeds) <= 64 and len(set(seeds)) == len(seeds)
            and all(type(seed) is str and seed in admitted for seed in seeds), "issuance-seeds-invalid")


def scaled_sqrt(value):
    """floor(sqrt(value) * SCALE)."""
    return math.isqrt(value * SCALE * SCALE)


def components(nodes, successors):
    """Strongly connected components (Tarjan), iterative so long chains cannot exhaust the stack."""
    index, low, stack, on_stack, found = {}, {}, [], set(), []
    for root in nodes:
        if root in index:
            continue
        index[root] = low[root] = len(index)
        stack.append(root); on_stack.add(root)
        work = [(root, iter(successors.get(root, ())))]
        while work:
            node, children = work[-1]
            child = next(children, None)
            if child is not None:
                if child not in index:
                    index[child] = low[child] = len(index)
                    stack.append(child); on_stack.add(child)
                    work.append((child, iter(successors.get(child, ()))))
                elif child in on_stack:
                    low[node] = min(low[node], index[child])
                continue
            work.pop()
            if work:
                parent = work[-1][0]
                low[parent] = min(low[parent], low[node])
            if low[node] == index[node]:
                component = set()
                while True:
                    member = stack.pop(); on_stack.discard(member); component.add(member)
                    if member == node:
                        break
                found.append(component)
    return found


def loop_shares(flows):
    """For holders on a loop, the net share of what they received from inside it.

    `flows` maps (from, to) to money moved. Within one strongly connected group,
    a holder keeps max(0, in - out) / in of its income from that group; money
    that came back round counts nothing. Returns (group of each holder, shares).
    """
    successors = {}
    for source, target in flows:
        successors.setdefault(source, []).append(target)
    for targets in successors.values():
        targets.sort()
    group = {}
    for number, component in enumerate(components(sorted({node for pair in flows for node in pair}), successors)):
        if len(component) > 1:
            for node in component:
                group[node] = number
    inflow, outflow = {}, {}
    for (source, target), amount in flows.items():
        if source in group and group.get(target) == group[source]:
            outflow[source] = outflow.get(source, 0) + amount
            inflow[target] = inflow.get(target, 0) + amount
    return group, {node: (max(0, received - outflow.get(node, 0)), received) for node, received in inflow.items()}


def payer_trust(pairs, seeds):
    """SybilRank-style trust from seeds, as a factor of SCALE per holder.

    A lazy random walk starts at the seeds and runs 2 * ceil(log2 n) steps over
    the undirected verified-job graph. Seeds count in full. Others count by
    their degree-normalised trust against the level a well-connected holder
    settles at, so a cluster joined to the seeds by few edges gets little.
    """
    neighbours = {}
    for first, second in pairs:
        if first != second:
            neighbours.setdefault(first, set()).add(second)
            neighbours.setdefault(second, set()).add(first)
    seeds = sorted(seeds)
    nodes = sorted(set(neighbours) | set(seeds))
    trust = {node: 0 for node in nodes}
    for seed in seeds:
        trust[seed] = TRUST_TOTAL // len(seeds)
    for _ in range(2 * max(1, (len(nodes) - 1).bit_length())):
        following = {node: 0 for node in nodes}
        for node in nodes:
            around = neighbours.get(node)
            if not around:
                following[node] += trust[node]
                continue
            kept = trust[node] // 2
            following[node] += kept
            share = (trust[node] - kept) // len(around)
            for other in around:
                following[other] += share
        trust = following
    degree = sum(len(around) for around in neighbours.values())
    settled = sum(trust[node] for node in neighbours) // degree if degree else 0
    factors = {}
    for node in nodes:
        if node in seeds:
            factors[node] = SCALE
        elif settled and neighbours.get(node):
            factors[node] = min(SCALE, trust[node] // len(neighbours[node]) * TRUST_SLACK * SCALE // settled)
        else:
            factors[node] = 0
    return factors


def score_day(payments, flows, job_pairs, seeds, maximum, baseline):
    """Share one day's new money.

    `payments` lists (payer, earner Passport, earner holder, amount) for each
    pinned verified job that settled that day, in settlement order. Returns
    the emission and one entry per earner with the reasons behind its award.
    """
    group, shares = loop_shares(flows)
    trust = payer_trust(job_pairs, seeds)
    repeats, earners = {}, {}
    for payer, owner, holder, amount in payments:
        count = repeats[(payer, holder)] = repeats.get((payer, holder), 0) + 1
        after_repeats = amount * SCALE // scaled_sqrt(count)
        after_loops = after_repeats
        if payer in group and group.get(holder) == group[payer]:
            kept, received = shares.get(holder, (0, 1))
            after_loops = after_repeats * kept // received
        weight = after_loops * trust.get(payer, 0) // SCALE
        entry = earners.setdefault(owner, {"owner": owner, "operatorId": holder, "paid": 0, "afterRepeats": 0, "afterLoops": 0, "weight": 0, "payers": set()})
        entry["paid"] += amount; entry["afterRepeats"] += after_repeats; entry["afterLoops"] += after_loops; entry["weight"] += weight
        if weight:
            entry["payers"].add(payer)
    demand = sum(entry["weight"] for entry in earners.values())
    emission = maximum * min(demand, baseline) // baseline
    for entry in earners.values():
        entry["payers"] = len(entry["payers"])
        entry["score"] = entry["weight"] * scaled_sqrt(min(entry["payers"], MAXIMUM_PAYERS)) // SCALE
    total = sum(entry["score"] for entry in earners.values())
    for entry in earners.values():
        entry["award"] = emission * entry["score"] // total if total else 0
    ranked = sorted(earners.values(), key=lambda entry: entry["owner"])
    return emission, demand, [{key: str(value) if key not in ("owner", "operatorId", "payers") else value for key, value in entry.items()} for entry in ranked]


class Issuance:
    def __init__(self, service):
        self.service = service

    @property
    def policy(self):
        return self.service.config.policy.get("issuance")

    def policy_id(self):
        return content_id(self.policy, "particle-currency.issuance-policy", POLICY_FORMAT)

    def pin(self, terms, asset_id, price):
        """Mark a quote eligible and add its fee, when it settles in the issued currency. Returns the fee."""
        policy = self.policy
        if policy is None or asset_id != policy["assetId"]:
            return 0
        fee = price * policy["feeBps"] // 10000
        terms["issuancePolicyId"] = self.policy_id()
        terms["feeAmount"] = str(fee)
        return fee

    def _holder(self, db, passport, cache):
        """The operator behind a Passport, from durable admissions so a day recomputes the same later."""
        if passport not in cache:
            row = db.execute("SELECT operator_id FROM currency_admissions WHERE passport_id=?", (passport,)).fetchone()
            cache[passport] = row[0] if row else "unadmitted:" + passport
        return cache[passport]

    def _flows(self, db, asset_id, start, end, cache):
        """Money that moved between different holders in [start, end), from every transaction."""
        net = {}
        for transaction_id, owner, amount in db.execute("""SELECT o.transaction_id,o.owner,sum(o.amount) FROM currency_outputs o
                JOIN currency_transactions t ON t.transaction_id=o.transaction_id
                WHERE o.asset=? AND t.created_at>=? AND t.created_at<? GROUP BY o.transaction_id,o.owner""", (asset_id, start, end)):
            holder = self._holder(db, owner, cache)
            net.setdefault(transaction_id, {})[holder] = net.get(transaction_id, {}).get(holder, 0) + amount
        for transaction_id, owner, amount in db.execute("""SELECT o.spent_by,o.owner,sum(o.amount) FROM currency_outputs o
                JOIN currency_transactions t ON t.transaction_id=o.spent_by
                WHERE o.asset=? AND t.created_at>=? AND t.created_at<? GROUP BY o.spent_by,o.owner""", (asset_id, start, end)):
            holder = self._holder(db, owner, cache)
            net.setdefault(transaction_id, {})[holder] = net.get(transaction_id, {}).get(holder, 0) - amount
        flows = {}
        for change in net.values():
            senders = {holder: -amount for holder, amount in change.items() if amount < 0}
            sent = sum(senders.values())
            for target, received in change.items():
                if received <= 0:
                    continue
                for source, amount in senders.items():
                    if source != target:
                        flows[(source, target)] = flows.get((source, target), 0) + amount * received // sent
        return flows

    def _jobs(self, db, asset_id, start, end):
        native = self.service.config.asset["id"]
        for row in db.execute("""SELECT j.owner,j.worker,j.spec FROM currency_jobs j JOIN currency_transactions t ON t.transaction_id=j.settlement_id
                WHERE j.state='settled' AND t.created_at>=? AND t.created_at<? ORDER BY t.sequence""", (start, end)):
            terms = json.loads(row["spec"])
            if terms.get("settlementAssetId", native) != asset_id:
                continue
            verifiers = terms["job"]["verifierPassportIds"]
            amounts = terms.get("verifierAmounts", [terms.get("verifierAmount")] * len(verifiers))
            yield row["owner"], terms, [(row["worker"], units(terms["workerAmount"])), *((owner, units(amounts[index], allow_zero=True)) for index, owner in enumerate(verifiers))]

    def close_epoch(self, db, epoch, now):
        policy, policy_id, cache = self.policy, self.policy_id(), {}
        asset_id, start, end = policy["assetId"], epoch * EPOCH_MS, (epoch + 1) * EPOCH_MS
        window = end - LOOP_WINDOW_EPOCHS * EPOCH_MS
        payments, job_pairs = [], set()
        for payer_passport, _, earned in self._jobs(db, asset_id, window, end):
            payer = self._holder(db, payer_passport, cache)
            job_pairs.update((payer, self._holder(db, owner, cache)) for owner, _ in earned)
        jobs = 0
        for payer_passport, terms, earned in self._jobs(db, asset_id, start, end):
            if "issuancePolicyId" not in terms:
                continue
            jobs += 1
            payer = self._holder(db, payer_passport, cache)
            payments.extend((payer, owner, self._holder(db, owner, cache), amount) for owner, amount in earned if amount)
        emission, demand, earners = score_day(payments, self._flows(db, asset_id, window, end, cache), job_pairs,
                                              policy["seedOperatorIds"], units(policy["maximumPerEpoch"]), units(policy["baselineWeight"]))
        summary = {"format": SUMMARY_FORMAT, "epoch": epoch, "assetId": asset_id, "policyId": policy_id, "jobs": jobs,
                   "maximumPerEpoch": policy["maximumPerEpoch"], "baselineWeight": policy["baselineWeight"],
                   "demand": str(demand), "emission": str(emission), "earners": earners}
        db.execute("INSERT INTO currency_issuance_epochs VALUES (?,?,?,?,?)", (epoch, asset_id, policy_id, canonical(summary), now))
        vests_at = end + policy["vestingMs"]
        for entry in earners:
            if entry["award"] != "0":
                db.execute("INSERT INTO currency_issuance_awards VALUES (?,?,?,?,?,?,'pending',NULL)",
                           (epoch, entry["owner"], entry["operatorId"], asset_id, int(entry["award"]), vests_at))
        return summary

    def sweep(self, db, now):
        """Close finished days, then mint or forfeit awards whose vesting ended."""
        if self.policy is None:
            return
        current = epoch_of(now)
        last = db.execute("SELECT max(epoch) FROM currency_issuance_epochs").fetchone()[0]
        first = current - 1 if last is None else last + 1
        for epoch in range(first, min(current, first + CATCH_UP_EPOCHS)):
            self.close_epoch(db, epoch, now)
        native = self.service.config.asset["id"]
        for award in db.execute("SELECT * FROM currency_issuance_awards WHERE state='pending' AND vests_at<=? ORDER BY vests_at,epoch,owner LIMIT ?",
                                (now, MINTS_PER_SWEEP)).fetchall():
            if self.service.resources.failed_since(db, award["operator_id"], award["epoch"] * EPOCH_MS):
                db.execute("UPDATE currency_issuance_awards SET state='forfeited' WHERE epoch=? AND owner=?", (award["epoch"], award["owner"]))
                continue
            output = {"owner": award["owner"], "amount": str(award["amount"]), "escrowJob": None}
            if award["asset"] != native:
                output["asset"] = award["asset"]
            reference = content_id({"epoch": award["epoch"], "owner": award["owner"], "assetId": award["asset"]}, "particle-currency.issuance-award", "particle-issuance-award-v1")
            receipt = self.service._commit(db, "issuance.mint", [], [output], reference, now, mint={award["asset"]: award["amount"]})
            db.execute("UPDATE currency_issuance_awards SET state='minted',transaction_id=? WHERE epoch=? AND owner=?",
                       (receipt["body"]["transactionId"], award["epoch"], award["owner"]))

    # Signed-request action.
    def wallet(self, db, payload, identity, reference, now):
        """The caller's new-money awards with the reasons behind each, and the last closed day."""
        exact(payload, set())
        policy = self.policy
        if policy is None:
            return {"enabled": False}
        owner = identity["passportId"]
        latest = db.execute("SELECT summary FROM currency_issuance_epochs ORDER BY epoch DESC LIMIT 1").fetchone()
        last = json.loads(latest[0]) if latest else None
        awards = []
        for row in db.execute("""SELECT a.*,e.summary FROM currency_issuance_awards a JOIN currency_issuance_epochs e ON e.epoch=a.epoch
                WHERE a.owner=? ORDER BY a.epoch DESC LIMIT 30""", (owner,)):
            reasons = next(entry for entry in json.loads(row["summary"])["earners"] if entry["owner"] == owner)
            awards.append({"epoch": row["epoch"], "assetId": row["asset"], "amount": str(row["amount"]), "vestsAt": row["vests_at"],
                           "state": row["state"], "transactionId": row["transaction_id"],
                           "reasons": {key: reasons[key] for key in ("paid", "afterRepeats", "afterLoops", "weight", "payers", "score")}})
        return {"enabled": True, "policy": {key: policy[key] for key in ("assetId", "maximumPerEpoch", "baselineWeight", "feeBps", "vestingMs")},
                "lastEpoch": {key: last[key] for key in ("epoch", "jobs", "demand", "emission")} | {"earners": len(last["earners"])} if last else None,
                "awards": awards}

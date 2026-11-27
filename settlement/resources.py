# SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha
"""Qualified finite offers, immutable job prices and additional NET/STO evidence."""
import base64
import json
import re
import secrets

from .contracts import canonical, content_id, digest_id, exact, identifier, integer, require, signing_bytes, units, SettlementError
from .identity import public_key_hex, sign_hex
from .resource_policy import DIMENSIONS, prs_policy_id
from .resource_work import decoded_bytes, resource_input, resource_result
from .lease_merkle import chunk_count, chunk_length, verify as verify_lease_chunk
from .verification import effective_verification_policy, select_verifiers, verify_auditor_quorum
from .service_pricing import resource_profile, offer_matches_network, service_quote_binding, require_service_quote_scope


RUNNER_POLICY_FORMAT = "particle-runner-policy-v1"
LEASE_KIND = "sto-merkle-lease-v1"
STORAGE_KINDS = ("sto-retained-chunk-v1", LEASE_KIND)
STAGING_WINDOW = 64  # Chunks held per lease and direction: at most 4 MiB in flight.


def lease_checks(retention_ms):
    """One storage check per 10 seconds of retention, from 2 to 12."""
    return max(2, min(12, retention_ms // 10000))


def next_check(funded_at, retention_ms, checks, stage):
    """An unpredictable time inside this check's own slice of the retention period."""
    window = retention_ms // checks
    return funded_at + stage * window + window // 4 + secrets.randbelow(max(1, window // 2))
MAX_RUNNER_PAUSE_MS = 24 * 60 * 60000
DECLINE_REASONS = ("paused", "in-use", "schedule", "battery", "pressure", "limits", "busy", "other")
CAPABILITY_FIELDS = {"format", "runner", "userState", "pressure", "cpuPercent", "logicalCores", "gpu", *DIMENSIONS}
CAPABILITY_PRESSURE = ("nominal", "fair", "serious", "critical", "unknown")


def node_capabilities(value):
    """Coarse, owner-limited capacity a node reports with its consent heartbeat."""
    exact(value, CAPABILITY_FIELDS)
    require(value["format"] == "particle-node-capabilities-v1", "resource-capabilities-format")
    require(value["runner"] in ("browser", "installed"), "resource-capabilities-runner")
    require(value["userState"] in ("active", "idle", "unknown") and value["pressure"] in CAPABILITY_PRESSURE, "resource-capabilities-state")
    integer(value["cpuPercent"], 1, 100)
    integer(value["logicalCores"], 1, 1024)
    require(type(value["gpu"]) is bool, "resource-capabilities-gpu")
    for name in DIMENSIONS:
        integer(value[name], 0, 2**40)
    return value


class ResourceMarket:
    def __init__(self, service):
        self.service = service

    @property
    def policy(self):
        return self.service.config.prs or {}

    def enabled(self):
        require(self.policy.get("resourcesEnabled") is True, "resources-disabled", 403)

    def profile(self, class_id):
        identifier(class_id)
        profile = next((item for item in self.policy.get("classes", []) if item["id"] == class_id), None)
        require(profile is not None, "resource-class-unavailable", 404)
        return profile

    def _signed(self, body, domain):
        key = self.service.config.private_key
        return {"body": body, "signerPublicKeyHex": public_key_hex(key), "signatureHex": sign_hex(key, signing_bytes(body, domain, body["format"]))}

    def catalog(self, db, payload, identity, reference, now):
        exact(payload, set())
        offers = []
        for row in db.execute("SELECT * FROM prs_resource_offers WHERE (state='open' AND expires_at>?) OR owner=? ORDER BY created_at DESC LIMIT 128", (now, identity["passportId"])):
            body = json.loads(row["body"])
            if not offer_matches_network(self.service, body):
                continue
            offers.append({"offerId": row["id"], **{key: value for key, value in body.items() if key not in ("operatorId", "identityHeadId", "reference", "grantId", "grantExpiresAt") and (key != "transportPeerId" or row["owner"] == identity["passportId"])}, "state": row["state"]})
        exchange = [self.service.exchange.public_offer(db, row) for row in db.execute("SELECT * FROM prs_exchange_offers WHERE (state='open' AND expires_at>?) OR owner=? ORDER BY expires_at DESC LIMIT 128", (now, identity["passportId"]))]
        return {"format": "particle-resource-catalog-v1", "nativeAssetId": self.service.config.asset["id"],
                "assets": [self.service.assets.describe(db, asset) for asset in self.service.assets.all(db)],
                "classes": [{key: value for key, value in resource_profile(self.service.pricing, db, item).items() if key != "qualifications"} for item in self.policy.get("classes", [])],
                "resourcesEnabled": self.policy.get("resourcesEnabled", False), "exchangeEnabled": self.policy.get("exchangeEnabled", False),
                "computeModes": sorted(self.service.config.policy["modes"]) if self.service.config.compute_enabled else [],
                "policyId": prs_policy_id(self.policy), "offers": offers, "exchangeOffers": exchange}

    def heartbeat(self, db, payload, identity, reference, now):
        self.enabled()
        exact(payload, {"resourceClassIds", "expiresAt"}, {"capabilities"})
        if "capabilities" in payload:
            node_capabilities(payload["capabilities"])
        classes = payload["resourceClassIds"]
        require(type(classes) is list and len(classes) <= 64 and all(type(item) is str for item in classes) and len(classes) == len(set(classes)), "resource-heartbeat-classes")
        require(identity["passportId"] in self.service.operators, "operator-not-admitted", 403)
        for class_id in classes:
            self.profile(class_id)
        require(now < integer(payload["expiresAt"]) <= now + self.service.config.policy["maximumHeartbeatMs"], "resource-heartbeat-expiry")
        grant = identity.get("grant") or {}
        body = {**payload, "identityHeadId": identity["headId"], "grantId": grant.get("grantId"), "grantExpiresAt": grant.get("expiresAt")}
        db.execute("INSERT INTO prs_resource_heartbeats VALUES (?,?,?) ON CONFLICT(passport_id) DO UPDATE SET expires_at=excluded.expires_at,body=excluded.body", (identity["passportId"], payload["expiresAt"], canonical(body)))
        return {"accepted": True, "expiresAt": payload["expiresAt"]}

    def consenting(self, db, owner, class_id, now):
        row = db.execute("SELECT h.body FROM prs_resource_heartbeats h JOIN currency_identities i ON i.passport_id=h.passport_id WHERE h.passport_id=? AND h.expires_at>? AND i.revoked=0", (owner, now)).fetchone()
        return row is not None and class_id in json.loads(row[0])["resourceClassIds"] and self.service._consent_record_current(db, owner, json.loads(row[0]), now)

    def capable(self, db, owner, profile, now):
        """Match the class requirements against the node's live report.

        A heartbeat without a report keeps admission-only matching, except for
        classes that need a GPU, which must be reported explicitly.
        """
        row = db.execute("SELECT body FROM prs_resource_heartbeats WHERE passport_id=? AND expires_at>?", (owner, now)).fetchone()
        if row is None:
            return False
        reported = json.loads(row[0]).get("capabilities")
        if reported is None:
            return profile.get("requiresGpu") is not True
        return (all(reported[name] >= profile["requirements"][name] for name in DIMENSIONS)
                and (profile.get("requiresGpu") is not True or reported["gpu"] is True)
                and reported["pressure"] != "critical")

    def qualification(self, owner, profile, until):
        operator = self.service._operator(owner)
        qualification = next((item for item in profile["qualifications"] if item["passportId"] == owner and item["expiresAt"] > until), None)
        require(qualification is not None and operator.get("qualified") and operator.get("measuredLatencyMs", 60001) <= profile["maximumLatencyMs"], "resource-qualification-unavailable", 409)
        return qualification

    def offer(self, db, payload, identity, reference, now):
        self.enabled()
        exact(payload, {"resourceClassId", "role", "assetId", "unitPrice", "capacity", "expiresAt"}, {"transportPeerId"})
        owner = identity["passportId"]
        operator_id = self.service._operator(owner)["operatorId"]
        profile = resource_profile(self.service.pricing, db, self.profile(payload["resourceClassId"]))
        require(payload["role"] in ("worker", "validator") and payload["role"] in self.service._operator(owner)["roles"], "resource-role-not-admitted", 403)
        qualification = self.qualification(owner, profile, now)
        require(payload["assetId"] in profile["assetIds"], "resource-offer-asset")
        self.service.assets.get(db, payload["assetId"])
        price = units(payload["unitPrice"])
        require(units(profile["minimumUnitPrice"]) <= price <= units(profile["maximumUnitPrice"]), "resource-offer-price-bounds")
        integer(payload["capacity"], 1, min(qualification["capacity"]["slots"], self.service._operator(owner)["capacitySlots"]))
        require(now < integer(payload["expiresAt"]) <= min(now + self.policy["offerTtlMs"], qualification["expiresAt"]), "resource-offer-expiry")
        require(self.consenting(db, owner, profile["id"], now), "resource-consent-required", 403)
        if profile["category"] == "NET" and payload["role"] == "worker":
            identifier(payload.get("transportPeerId"))
        else:
            require("transportPeerId" not in payload, "unexpected-transport-peer")
        # Passport aliases keep their own inventory and payout ownership, but
        # cannot reset the admitted operator's pricing history or offer budget.
        require(db.execute("SELECT count(*) FROM prs_resource_offers o JOIN currency_admissions a ON a.passport_id=o.owner WHERE a.operator_id=? AND o.state='open'", (operator_id,)).fetchone()[0] < self.policy["maximumOffers"], "resource-offer-limit", 409)
        for existing in db.execute("SELECT body FROM prs_resource_offers WHERE owner=? AND class_id=? AND role=? AND state='open' AND expires_at>?", (owner, profile["id"], payload["role"], now)):
            previous_offer = json.loads(existing[0])
            require(not offer_matches_network(self.service, previous_offer) or previous_offer["assetId"] != payload["assetId"], "resource-offer-already-open", 409)
        for previous in db.execute("SELECT o.* FROM prs_resource_offers o JOIN currency_admissions a ON a.passport_id=o.owner WHERE a.operator_id=? AND o.class_id=? AND o.role=? ORDER BY o.created_at DESC,o.id", (operator_id, profile["id"], payload["role"])):
            prior = json.loads(previous["body"])
            if not offer_matches_network(self.service, prior) or prior["assetId"] != payload["assetId"]:
                continue
            old_price = units(prior["unitPrice"])
            if now // self.policy["priceEpochMs"] == previous["created_at"] // self.policy["priceEpochMs"]:
                require(old_price == price, "resource-price-epoch-locked", 409)
            else:
                require(abs(price - old_price) * 10000 <= old_price * self.policy["maximumPriceChangeBps"], "resource-price-change-limit", 409)
            break
        grant = identity.get("grant") or {}
        body = {**payload, "owner": owner, "operatorId": operator_id, "identityHeadId": identity["headId"], "reference": reference, "grantId": grant.get("grantId"), "grantExpiresAt": grant.get("expiresAt")}
        if self.service.request_version == "particle-currency-request-v2":
            body.update(networkId=self.service.request_network, ledgerId=self.service.ledger_id)
        offer_id = content_id(body, "particle-resource.offer", "particle-resource-offer-v1")
        db.execute("INSERT INTO prs_resource_offers VALUES (?,?,?,?,'open',?,?,?)", (offer_id, owner, profile["id"], payload["role"], payload["expiresAt"], now, canonical(body)))
        scope = {key: body[key] for key in ("networkId", "ledgerId") if key in body}
        return {"offerId": offer_id, "offer": {"offerId": offer_id, **payload, **scope, "owner": owner, "state": "open"}}

    def withdraw(self, db, payload, identity, reference, now):
        exact(payload, {"offerId"}); digest_id(payload["offerId"])
        row = db.execute("SELECT owner FROM prs_resource_offers WHERE id=?", (payload["offerId"],)).fetchone()
        require(row is not None and row[0] == identity["passportId"], "resource-offer-not-authorized", 403)
        # Accepted jobs keep their terms; withdrawal prevents future reservations.
        db.execute("UPDATE prs_resource_offers SET state='withdrawn' WHERE id=?", (payload["offerId"],))
        return {"offerId": payload["offerId"], "state": "withdrawn"}

    def _holds(self, db, owner):
        return db.execute("SELECT r.* FROM prs_capacity_reservations r JOIN prs_resource_quotes q ON q.id=r.quote_id LEFT JOIN currency_jobs j ON j.id=q.job_id WHERE r.owner=? AND (q.state='open' OR (q.state='funded' AND j.state IN ('funded','disputed','cancelled')))", (owner,)).fetchall()

    def _capacity(self, db, owner, offer_id, offer, profile, qualification, exclude_quote=None):
        holds = [row for row in self._holds(db, owner) if row["quote_id"] != exclude_quote]
        legacy_jobs = [json.loads(row[0]) for row in db.execute("SELECT spec FROM currency_jobs WHERE state IN ('funded','disputed','cancelled')")]
        legacy = sum(not item.get("resourceClassId") and owner in [item["job"]["workerPassportId"], *item["job"]["verifierPassportIds"]] for item in legacy_jobs)
        require(len(holds) + legacy < min(qualification["capacity"]["slots"], self.service._operator(owner)["capacitySlots"]), "resource-capacity-exhausted", 409)
        require(sum(row["offer_id"] == offer_id for row in holds) < offer["capacity"], "resource-offer-capacity-exhausted", 409)
        for dimension in DIMENSIONS:
            used = sum(json.loads(row["body"])[dimension] for row in holds)
            require(used + profile["requirements"][dimension] <= qualification["capacity"][dimension], "resource-bottleneck-exhausted", 409)

    def _destination_operator(self, db, value):
        passport = value.get("destinationPassportId")
        known = db.execute("SELECT operator_id FROM currency_admissions WHERE passport_id=?", (passport,)).fetchone()
        if known is not None:
            return known["operator_id"]
        destination = self.service.operators.get(passport)
        return destination["operatorId"] if destination else None

    def verify_verification_terms(self, db, terms, owner, *, funding=False):
        """Recheck the pinned audit rule without retroactively changing accepted jobs."""
        if funding:
            current = effective_verification_policy(self.service.config)
            require("verificationPolicy" in terms and terms["verificationPolicy"] == current,
                    "resource-verification-policy-changed", 409)
        elif "verificationPolicy" not in terms:
            return
        spec = terms["job"]
        worker = self.service._operator(spec["workerPassportId"])
        validators = [self.service._operator(owner) for owner in spec["verifierPassportIds"]]
        requester = self.service._operator(owner)["operatorId"]
        excluded = {requester, terms["requesterOperatorId"]}
        if spec["workloadKind"] == "net-verified-chunk-v1":
            destination = self._destination_operator(db, json.loads(spec["inputCanonical"]))
            excluded.update(value for value in (terms.get("verificationDestinationOperatorId"), destination) if value is not None)
        require(all(item["operatorId"] not in excluded for item in [worker, *validators]),
                "resource-endpoint-independence-invalid", 409)
        verify_auditor_quorum(terms["verificationPolicy"], validators, requester, worker["operatorId"])

    def _participants(self, db, identity, profile, asset_id, input_value, now, deadline, verification_policy, count=1):
        owner = identity["passportId"]
        trust, records = self.policy.get("trust"), {}
        excluded_operators = {self.service._operator(owner)["operatorId"]}
        if profile["category"] == "NET":
            destination = self._destination_operator(db, input_value)
            if destination is not None:
                excluded_operators.add(destination)
        eligible = []
        for row in db.execute("SELECT * FROM prs_resource_offers WHERE class_id=? AND state='open' AND expires_at>? ORDER BY id LIMIT 1024", (profile["id"], now)):
            body = json.loads(row["body"])
            if not offer_matches_network(self.service, body) or body["assetId"] != asset_id or row["owner"] == owner:
                continue
            if not units(profile["minimumUnitPrice"]) <= units(body["unitPrice"]) <= units(profile["maximumUnitPrice"]):
                continue
            if profile["category"] == "NET" and row["owner"] == input_value["destinationPassportId"]:
                continue
            try:
                if self.service._operator(row["owner"])["operatorId"] in excluded_operators:
                    continue
                qualification = self.qualification(row["owner"], profile, deadline)
                require(row["role"] in self.service._operator(row["owner"])["roles"] and self.consenting(db, row["owner"], profile["id"], now) and self.service._consent_record_current(db, row["owner"], body, now), "resource-provider-unavailable", 409)
                require(self.capable(db, row["owner"], profile, now), "resource-provider-incapable", 409)
                if profile["workloadKind"] == LEASE_KIND and row["role"] == "worker":
                    require(self._lease_room(db, row["owner"], now) >= input_value["byteLength"], "resource-provider-incapable", 409)
                if profile["category"] == "NET" and row["role"] == "worker":
                    require(body["transportPeerId"] not in (input_value["sourcePeerId"], input_value["destinationPeerId"]), "relay-distinct-peers-required")
                self._capacity(db, row["owner"], row["id"], body, profile, qualification)
                if trust is not None and row["role"] == "worker":
                    operator = self.service._operator(row["owner"])["operatorId"]
                    record = records.setdefault(operator, self.track_record(db, operator, now))
                    require(record["strikes"] == 0, "resource-worker-suspended", 409)
                    if record["settled"] < trust["probationJobs"]:
                        require(units(body["unitPrice"]) * count <= units(trust["probationMaximumWorkerAmount"])
                                and record["active"] < trust["probationConcurrentJobs"], "resource-worker-on-probation", 409)
            except SettlementError:
                continue
            eligible.append({"offerId": row["id"], **body, "admission": self.service._operator(row["owner"]), "qualification": qualification})
        eligible.sort(key=lambda item: (units(item["unitPrice"]), item["offerId"]))
        # With a trust policy, equal prices go to the worker with more settled jobs.
        settled = lambda item: records.get(item["admission"]["operatorId"], {}).get("settled", 0)
        choices = []
        for worker in [item for item in eligible if item["role"] == "worker"][:128]:
            candidates = [item for item in eligible if item["role"] == "validator"]
            selected = select_verifiers([item["admission"] for item in candidates],
                excluded_operators | {worker["admission"]["operatorId"]}, verification_policy)
            if selected:
                validators = [next(item for item in candidates if item["owner"] == admission["passportId"]) for admission in selected]
                choices.append([worker, *validators])
        require(choices, "independent-resource-capacity-unavailable", 409)
        return min(choices, key=lambda items: (sum(units(item["unitPrice"]) for item in items), -settled(items[0]), tuple(item["offerId"] for item in items)))

    def quote(self, db, payload, identity, reference, now):
        self.enabled()
        verification_policy = effective_verification_policy(self.service.config)
        exact(payload, {"applicationId", "accordTaskId", "demandId", "resourceClassId", "inputCanonical", "inputDigest", "runtimeManifestDigest", "paymentAssetId", "maximumAmount", "units"}, {"settlementAssetId", "checkpointDigest"})
        identifier(payload["applicationId"]); identifier(payload["demandId"]); digest_id(payload["accordTaskId"])
        owner = identity["passportId"]
        application = next((item for item in self.service.config.policy["applications"] if item["applicationId"] == payload["applicationId"]), None)
        require(application is not None and owner in application["requesterPassportIds"] and payload["accordTaskId"] in application["accordTaskIds"], "application-demand-not-authorized", 403)
        self.service.demands.guard_quote(db, payload, identity, now)
        self.service.exchange.guard_quote_rate(db, owner, reference, now)
        require(db.execute("SELECT 1 FROM currency_demands WHERE owner=? AND application_id=? AND demand_id=?", (owner, payload["applicationId"], payload["demandId"])).fetchone() is None, "demand-already-funded", 409)
        require(self.service.exchange.open_count(db, "prs_resource_quotes", owner, now) < self.service.config.policy["maximumPendingJobs"], "pending-resource-quote-limit", 409)
        profile = resource_profile(self.service.pricing, db, self.profile(payload["resourceClassId"]))
        value, count = resource_input(payload, profile, self.service.config.policy)
        source = self.service.assets.get(db, payload["paymentAssetId"])["id"]
        settlement = self.service.assets.get(db, payload.get("settlementAssetId"))["id"]
        require(settlement in profile["assetIds"], "resource-settlement-asset-unavailable")
        expiry = now + profile["quoteTtlMs"]
        duration = value.get("retentionMs", 0) + profile["deadlineMs"]
        deadline = expiry + duration
        participants = self._participants(db, identity, profile, settlement, value, now, deadline, verification_policy, count)
        charges = [units(item["unitPrice"]) * count for item in participants]
        pins = {}
        total = sum(charges)
        total += self.service.issuance.pin(pins, settlement, total)
        require(total <= 2**63 - 1, "resource-price-overflow")
        maximum = units(payload["maximumAmount"])
        terms = {"format": "particle-resource-job-terms-v1", "resourceClassId": profile["id"], "owner": owner, "identityHeadId": identity["headId"],
                 "policyId": prs_policy_id(self.policy), "basePolicyId": self.service.config.policy_id, "profile": profile, "paymentAssetId": source, "settlementAssetId": settlement,
                 "totalAmount": str(total), "workerAmount": str(charges[0]), "verifierAmounts": [str(item) for item in charges[1:]],
                 "expiresAt": expiry, "reference": reference, "maximumInputBytes": profile["maximumInputBytes"],
                 "assignmentDurationMs": duration, "requesterOperatorId": self.service._operator(owner)["operatorId"],
                 "verificationPolicy": verification_policy,
                 "verificationDestinationOperatorId": self._destination_operator(db, value) if profile["category"] == "NET" else None,
                 "admissions": [item["admission"] for item in participants], "participants": participants,
                 "job": {key: payload[key] for key in ("applicationId", "accordTaskId", "demandId", "inputCanonical", "inputDigest", "runtimeManifestDigest")}}
        if "checkpointDigest" in payload:
            terms["job"]["checkpointDigest"] = payload["checkpointDigest"]
        terms.update(pins)
        terms.update(service_quote_binding(self.service.pricing, db, source, total))
        trust = self.policy.get("trust") or {}
        if profile["category"] == "STO" and trust.get("heldBackBps"):
            terms["heldBack"] = {"bps": trust["heldBackBps"], "ms": trust["heldBackMs"]}
        if "_demandBudget" in identity:
            terms["demandBudget"] = dict(identity["_demandBudget"])
        if source != settlement:
            exchange = self.service.exchange.quote(db, {"sellAssetId": source, "buyAssetId": settlement, "buyAmount": str(total), "maximumSellAmount": str(maximum)}, identity, reference, now, purpose="resource:" + reference, expires_at=expiry)
            terms["exchangeQuoteId"] = exchange["quoteId"]
            terms["maximumCharge"] = exchange["sellAmount"]
            terms["expiresAt"] = min(expiry, exchange["expiresAt"])
            if "maximumDebit" in exchange:
                terms.update({key: exchange[key] for key in ("networkId", "ledgerId", "policyRevision", "fees", "maximumDebit")})
                terms["paymentPrincipal"] = exchange["sellAmount"]
                terms["maximumCharge"] = next(item["amount"] for item in exchange["maximumDebit"] if item["asset"]["assetId"] == source)
        else:
            require(total <= maximum, "resource-price-exceeds-limit", 409)
            self.service.demands.require_quote_funds(db, identity, source, total, now)
            terms["maximumCharge"] = str(total)
            if "maximumDebit" in terms:
                terms["paymentPrincipal"] = str(total)
        terms["job"].update({"resourceClassId": profile["id"], "workloadKind": profile["workloadKind"], "mode": "batch", "units": str(count),
            "assignmentEpoch": "1", "workerPassportId": participants[0]["owner"], "verifierPassportIds": [item["owner"] for item in participants[1:]],
            "deadline": deadline, "refundAt": deadline + profile["refundDelayMs"]})
        if self.service.config.policy.get("evidencePolicy") is not None:
            terms["evidencePolicy"] = self.service.evidence.pin_policy(self.service.config.policy["evidencePolicy"], terms["job"])
        quote_id = content_id(terms, "particle-resource.quote", "particle-resource-quote-v1")
        terms["job"]["jobId"] = content_id(quote_id, "particle-resource.job", "particle-resource-job-v1")
        db.execute("INSERT INTO prs_resource_quotes VALUES (?,?,'open',?,?,NULL)", (quote_id, owner, terms["expiresAt"], canonical(terms)))
        for item in participants:
            db.execute("INSERT INTO prs_capacity_reservations VALUES (?,?,?,?)", (quote_id, item["offerId"], item["owner"], canonical(profile["requirements"])))
        keys = ("expiresAt", "paymentAssetId", "maximumCharge", "settlementAssetId", "totalAmount", "workerAmount", "verifierAmounts", "job", "exchangeQuoteId", "feeAmount",
                "networkId", "ledgerId", "policyRevision", "fees", "maximumDebit", "paymentPrincipal")
        return {"quoteId": quote_id, **{key: terms[key] for key in keys if key in terms}}

    def fund(self, db, payload, identity, reference, now):
        exact(payload, {"quoteId"}); digest_id(payload["quoteId"])
        row = db.execute("SELECT * FROM prs_resource_quotes WHERE id=?", (payload["quoteId"],)).fetchone()
        require(row is not None and row["owner"] == identity["passportId"], "resource-quote-not-authorized", 403)
        terms = json.loads(row["body"])
        require_service_quote_scope(self.service, terms)
        if row["job_id"]:
            job = json.loads(db.execute("SELECT spec FROM currency_jobs WHERE id=?", (row["job_id"],)).fetchone()[0])["job"]
            return {"job": job, "receipt": self.service._receipt(db, self.service._funding_id(db, job["jobId"]))}
        self.enabled()
        require(row["state"] == "open" and now < row["expires_at"] and terms["identityHeadId"] == identity["headId"] and terms["policyId"] == prs_policy_id(self.policy) and terms.get("basePolicyId") == self.service.config.policy_id, "resource-quote-expired-or-policy-changed", 409)
        owner, spec, profile = row["owner"], terms["job"], terms["profile"]
        self.verify_verification_terms(db, terms, owner, funding=True)
        require(db.execute("SELECT count(*) FROM currency_jobs WHERE owner=? AND state IN ('funded','disputed','cancelled')", (owner,)).fetchone()[0] < self.service.config.policy["maximumPendingJobs"], "pending-job-limit", 409)
        require(db.execute("SELECT 1 FROM currency_demands WHERE owner=? AND application_id=? AND demand_id=?", (owner, spec["applicationId"], spec["demandId"])).fetchone() is None, "demand-already-funded", 409)
        for item in terms["participants"]:
            qualification = self.qualification(item["owner"], profile, spec["deadline"])
            require(self.consenting(db, item["owner"], profile["id"], now), "resource-consent-expired", 409)
            require(self.capable(db, item["owner"], profile, now), "resource-capability-changed", 409)
            require(item["role"] in self.service._operator(item["owner"])["roles"] and self.service._operator(item["owner"])["operatorId"] == item["admission"]["operatorId"] and self.service._consent_record_current(db, item["owner"], item, now), "resource-admission-or-grant-changed", 409)
            offer = db.execute("SELECT state,expires_at FROM prs_resource_offers WHERE id=?", (item["offerId"],)).fetchone()
            require(offer and offer["state"] == "open" and now < offer["expires_at"], "resource-offer-withdrawn", 409)
            self._capacity(db, item["owner"], item["offerId"], item, profile, qualification, row["id"])
        value = json.loads(spec["inputCanonical"])
        if profile["category"] in ("PHY", "CMP"):
            require(db.execute("SELECT 1 FROM prs_work_claims WHERE owner=? AND application_id=? AND task_id=? AND input_digest=?", (owner, spec["applicationId"], spec["accordTaskId"], spec["inputDigest"])).fetchone() is None, "resource-work-already-funded", 409)
        if profile["category"] == "NET":
            prior = db.execute("SELECT r.chunk_id,r.range_start,r.range_end,r.receipt,j.state FROM prs_delivery_ranges r JOIN currency_jobs j ON j.id=r.job_id WHERE r.application_id=? AND r.delivery_id=?", (spec["applicationId"], value["deliveryId"])).fetchall()
            require(all(item["chunk_id"] == value["chunkId"] for item in prior), "delivery-content-conflict", 409)
            require(not any((item["state"] != "refunded" or item["receipt"] is not None) and item["range_start"] < value["offset"] + value["length"] and item["range_end"] > value["offset"] for item in prior), "delivery-range-already-funded", 409)
        if profile["category"] == "STO":
            require(db.execute("SELECT 1 FROM prs_storage_leases WHERE owner=? AND lease_id=?", (owner, value["leaseId"])).fetchone() is None, "storage-lease-already-funded", 409)
            spec.update({"fundedAt": now, "retainUntil": now + value["retentionMs"]})
            if profile["workloadKind"] == LEASE_KIND:
                # A host that kept a fraction f of the data passes all checks with chance f ** checks.
                spec["storageChecks"] = lease_checks(value["retentionMs"])
                worker = terms["participants"][0]["owner"]
                require(self._lease_room(db, worker, now) >= value["byteLength"], "resource-capability-changed", 409)
                # Installed runners have no mesh connection, so their data moves through bounded staging.
                spec["transfer"] = "staging" if self._reported(db, worker, now)["runner"] == "installed" else "mesh"
        if "exchangeQuoteId" in terms:
            receipt = self.service.exchange.execute(db, terms["exchangeQuoteId"], identity, now, purpose="resource:" + terms["reference"], escrow_job=spec["jobId"])
        else:
            inputs, change, change_escrow = self.service.demands.funding_inputs(db, identity, terms, row["id"], now)
            outputs = [{"owner": owner, "amount": terms["totalAmount"], "asset": terms["settlementAssetId"], "escrowJob": spec["jobId"]}]
            if change:
                outputs.append({"owner": owner, "amount": str(change), "asset": terms["settlementAssetId"], "escrowJob": change_escrow})
            receipt = self.service._commit(db, "resources.fund", inputs, outputs, row["id"], now)
        authorization = {"format": "particle-resource-authorization-v1", "networkId": self.service.config.network_id,
            **{key: spec[key] for key in ("jobId", "assignmentEpoch", "resourceClassId", "workerPassportId", "verifierPassportIds", "inputDigest", "inputCanonical")}, "issuedAt": now, "expiresAt": spec["deadline"]}
        if profile["category"] == "NET":
            authorization["workerPeerId"] = terms["participants"][0]["transportPeerId"]
        spec["authorization"] = self._signed(authorization, "particle-resource.authorization.signature")
        refund_at = spec["refundAt"]
        if self.policy.get("acceptance") is not None:
            # Until the worker accepts, the existing refund sweep returns funds at acceptBy.
            spec["acceptBy"] = min(now + self.policy["acceptance"]["acceptTtlMs"], spec["deadline"])
            refund_at = spec["acceptBy"]
        db.execute("INSERT INTO currency_jobs(id,owner,worker,state,deadline,refund_at,spec) VALUES (?,?,?,'funded',?,?,?)", (spec["jobId"], owner, spec["workerPassportId"], spec["deadline"], refund_at, canonical(terms)))
        if spec.get("transfer") == "staging":
            db.execute("INSERT INTO prs_lease_transfers VALUES (?,0,0)", (spec["jobId"],))
        self.service.demands.funded(db, terms, row["id"], spec["jobId"], now)
        db.execute("INSERT INTO currency_demands VALUES (?,?,?,?)", (owner, spec["applicationId"], spec["demandId"], spec["jobId"]))
        db.execute("UPDATE prs_resource_quotes SET state='funded',job_id=? WHERE id=?", (spec["jobId"], row["id"]))
        if profile["category"] in ("PHY", "CMP"):
            db.execute("INSERT INTO prs_work_claims VALUES (?,?,?,?,?)", (owner, spec["applicationId"], spec["accordTaskId"], spec["inputDigest"], spec["jobId"]))
        elif profile["category"] == "NET":
            db.execute("INSERT INTO prs_delivery_ranges VALUES (?,?,?,?,?,?,?,NULL)", (owner, spec["applicationId"], value["deliveryId"], value["chunkId"], value["offset"], value["offset"] + value["length"], spec["jobId"]))
        else:
            interval = value["retentionMs"]
            intermediate = (next_check(now, interval, spec["storageChecks"], 0) if "storageChecks" in spec
                            else now + interval // 4 + secrets.randbelow(max(1, interval // 2)))
            db.execute("INSERT INTO prs_storage_leases VALUES (?,?,?,?,?,0)", (spec["jobId"], owner, value["leaseId"], spec["retainUntil"], intermediate))
        return {"job": spec, "receipt": receipt}

    def assignments(self, db, payload, identity, reference, now):
        exact(payload, set())
        jobs = []
        for row in db.execute("SELECT * FROM currency_jobs WHERE state='funded' AND deadline>? ORDER BY deadline", (now,)):
            terms = json.loads(row["spec"])
            if not terms.get("resourceClassId"):
                continue
            spec = terms["job"]
            owner = identity["passportId"]
            if "acceptBy" in spec and spec.get("acceptedAt") is None and now >= spec["acceptBy"]:
                continue  # Missed acceptance; the refund sweep returns the funds.
            guard = self.service.evidence.status(db, row, terms, owner) if owner in [row["worker"], *spec["verifierPassportIds"]] else None
            if guard is not None:
                if not guard["revealed"]:
                    jobs.append({**spec, "role": "worker" if owner == row["worker"] else "validator", "evidenceGuard": guard})
            elif owner == row["worker"] and (row["result"] is None or spec["workloadKind"] in STORAGE_KINDS):
                jobs.append({**spec, "role": "worker", **({"result": json.loads(row["result"])} if row["result"] else {})})
            elif owner in spec["verifierPassportIds"] and row["result"] and db.execute("SELECT 1 FROM currency_evidence WHERE job_id=? AND passport_id=?", (row["id"], owner)).fetchone() is None:
                jobs.append({**spec, "role": "validator", "result": json.loads(row["result"])})
            if jobs and len(canonical(jobs).encode("utf-8")) > 210000:
                jobs.pop(); break
            if len(jobs) == 8:
                break
        return {"jobs": jobs, "serverTime": now}

    def _worker_job(self, db, payload, identity):
        row, terms = self.service._job(db, payload, identity)
        spec = terms["job"]
        require(bool(terms.get("resourceClassId")), "resource-job-required")
        require(identity["passportId"] == row["worker"], "worker-required", 403)
        require(payload["assignmentEpoch"] == spec["assignmentEpoch"], "assignment-binding-invalid", 409)
        return row, terms, spec

    def accept(self, db, payload, identity, reference, now):
        exact(payload, {"jobId", "assignmentEpoch"}, {"transportPeerId"})
        row, terms, spec = self._worker_job(db, payload, identity)
        require("acceptBy" in spec, "resource-acceptance-not-required", 409)
        mesh = spec.get("transfer") == "mesh"
        require(("transportPeerId" in payload) == mesh, "lease-host-peer-required" if mesh else "unexpected-transport-peer")
        if mesh:
            identifier(payload["transportPeerId"])
        if spec.get("acceptedAt") is not None:
            return {"jobId": row["id"], "state": "accepted", "acceptedAt": spec["acceptedAt"]}
        require(row["state"] == "funded" and now < spec["acceptBy"], "resource-acceptance-expired", 409)
        spec["acceptedAt"] = now
        if mesh:
            spec["hostPeerId"] = payload["transportPeerId"]
        db.execute("UPDATE currency_jobs SET refund_at=?,spec=? WHERE id=?", (spec["refundAt"], canonical(terms), row["id"]))
        return {"jobId": row["id"], "state": "accepted", "acceptedAt": now}

    def decline(self, db, payload, identity, reference, now):
        """A worker that cannot run the job hands the funds straight back."""
        exact(payload, {"jobId", "assignmentEpoch", "reason"})
        row, terms, spec = self._worker_job(db, payload, identity)
        require(payload["reason"] in DECLINE_REASONS, "resource-decline-reason")
        if row["state"] == "refunded" and spec.get("declined"):
            return {"jobId": row["id"], "state": "refunded", "reason": spec["declined"]["reason"]}
        require(row["state"] == "funded" and row["result"] is None, "resource-decline-closed", 409)
        spec["declined"] = {"reason": payload["reason"], "at": now}
        db.execute("UPDATE currency_jobs SET refund_at=?,spec=? WHERE id=?", (now, canonical(terms), row["id"]))
        self._release_unworked(db, row["id"])
        refund = self.service._refund_job(db, db.execute("SELECT * FROM currency_jobs WHERE id=?", (row["id"],)).fetchone(), now)
        return {"jobId": row["id"], "state": "refunded", "reason": payload["reason"], "receipt": refund["receipt"]}

    def _operator_passports(self, db, operator_id):
        known = {passport for passport, item in self.service.operators.items() if item["operatorId"] == operator_id}
        known.update(row[0] for row in db.execute("SELECT passport_id FROM currency_admissions WHERE operator_id=?", (operator_id,)))
        return sorted(known)

    def _disputed(self, db, row):
        if row["state"] == "disputed":
            return True
        if row["result"] is None:
            return False
        result = json.loads(row["result"])
        for (body,) in db.execute("SELECT body FROM currency_evidence WHERE job_id=?", (row["id"],)):
            verdict = json.loads(body)
            if not (verdict["accepted"] is True and verdict["resultDigest"] == result["resultDigest"] == verdict["replayDigest"]):
                return True
        return False

    def track_record(self, db, operator_id, now):
        """Worker history for one operator across all of its Passports."""
        record = {"settled": 0, "active": 0, "strikes": 0}
        passports = self._operator_passports(db, operator_id)
        if not passports:
            return record
        since = now - (self.policy.get("trust") or {}).get("suspensionMs", 0)
        marks = ",".join("?" * len(passports))
        for row in db.execute(f"SELECT id,state,deadline,spec,result FROM currency_jobs WHERE worker IN ({marks})", passports):
            terms = json.loads(row["spec"])
            if not (terms.get("resourceClassId") or "acceptBy" in terms["job"]):
                continue
            lapse = terms["job"].get("lapsed")
            if row["state"] == "settled":
                record["settled"] += 1
            elif row["state"] == "funded":
                record["active"] += 1
            if (lapse and lapse["at"] > since) or (row["deadline"] > since and self._disputed(db, row)):
                record["strikes"] += 1
        return record

    def set_runner_policy(self, db, payload, identity, reference, now):
        """The Passport, never a device, sets what one of its linked runners shares.

        Fields left out keep their previous value, so a pause does not replace
        the runner's sharing settings. The runner validates the settings itself.
        """
        exact(payload, {"deviceId"}, {"sharing", "pausedUntil"})
        require(identity.get("grant") is None, "passport-key-required", 403)
        require(type(payload["deviceId"]) is str and re.fullmatch(r"prid:v1:device:[0-9a-f]{64}", payload["deviceId"]), "runner-device-invalid")
        require("sharing" in payload or "pausedUntil" in payload, "runner-policy-empty")
        if "sharing" in payload:
            require(type(payload["sharing"]) is dict and len(canonical(payload["sharing"]).encode("utf-8")) <= 8192, "runner-sharing-invalid")
        if "pausedUntil" in payload:
            require(payload["pausedUntil"] == 0 or now < integer(payload["pausedUntil"]) <= now + MAX_RUNNER_PAUSE_MS, "runner-pause-invalid")
        owner = identity["passportId"]
        row = db.execute("SELECT sequence,body FROM prs_runner_policies WHERE passport_id=? AND device_id=?", (owner, payload["deviceId"])).fetchone()
        previous = json.loads(row["body"]) if row else {"sharing": None, "pausedUntil": 0}
        body = {"format": RUNNER_POLICY_FORMAT, "deviceId": payload["deviceId"], "sequence": (row["sequence"] if row else 0) + 1,
                "sharing": payload.get("sharing", previous["sharing"]), "pausedUntil": payload.get("pausedUntil", previous["pausedUntil"]), "updatedAt": now}
        db.execute("INSERT INTO prs_runner_policies VALUES (?,?,?,?) ON CONFLICT(passport_id,device_id) DO UPDATE SET sequence=excluded.sequence,body=excluded.body",
                   (owner, payload["deviceId"], body["sequence"], canonical(body)))
        return body

    def runner_policy(self, db, payload, identity, reference, now):
        """A runner reads only its own settings; the Passport may read any of its runners."""
        exact(payload, set(), {"deviceId"})
        grant = identity.get("grant")
        device = grant["deviceId"] if grant else payload.get("deviceId")
        require(type(device) is str and payload.get("deviceId", device) == device, "runner-device-required", 403)
        row = db.execute("SELECT body FROM prs_runner_policies WHERE passport_id=? AND device_id=?", (identity["passportId"], device)).fetchone()
        return {"policy": json.loads(row["body"]) if row else None}

    def _reported(self, db, owner, now):
        row = db.execute("SELECT body FROM prs_resource_heartbeats WHERE passport_id=? AND expires_at>?", (owner, now)).fetchone()
        return json.loads(row[0]).get("capabilities") if row else None

    def _lease_room(self, db, owner, now):
        """Free storage a host reported, less leases it has not finished receiving.

        Stored leases already count against the host's own report.
        """
        reported = self._reported(db, owner, now)
        if reported is None:
            return 0
        held = 0
        for body, result in db.execute("SELECT spec,result FROM currency_jobs WHERE worker=? AND state IN ('funded','disputed')", (owner,)):
            job = json.loads(body)["job"]
            if job.get("workloadKind") == LEASE_KIND and result is None:
                held += json.loads(job["inputCanonical"])["byteLength"]
        return max(0, reported["storageBytes"] - held)

    def _lease(self, db, payload, identity):
        row, terms = self.service._job(db, payload, identity)
        spec = terms["job"]
        require(spec.get("workloadKind") == LEASE_KIND and spec.get("transfer") == "staging", "lease-staging-not-used", 409)
        require(identity["passportId"] in (row["owner"], row["worker"]), "lease-party-required", 403)
        return row, spec, json.loads(spec["inputCanonical"]), identity["passportId"] == row["owner"]

    def lease_transfer(self, db, payload, identity, reference, now):
        """A browser host that cannot reach the requester's peer moves the lease to staging."""
        exact(payload, {"jobId", "assignmentEpoch", "transfer"})
        row, terms, spec = self._worker_job(db, payload, identity)
        require(spec.get("workloadKind") == LEASE_KIND and payload["transfer"] == "staging", "lease-transfer-invalid")
        if spec.get("transfer") == "staging":
            return {"jobId": row["id"], "transfer": "staging"}
        require(row["state"] == "funded" and row["result"] is None, "lease-transfer-closed", 409)
        spec["transfer"] = "staging"
        db.execute("UPDATE currency_jobs SET spec=? WHERE id=?", (canonical(terms), row["id"]))
        db.execute("INSERT OR IGNORE INTO prs_lease_transfers VALUES (?,0,0)", (row["id"],))
        return {"jobId": row["id"], "transfer": "staging"}

    def stage_chunk(self, db, payload, identity, reference, now):
        """The owner uploads in order to its runner; the runner returns requested chunks."""
        exact(payload, {"jobId", "index", "bytesBase64", "proof"})
        row, spec, source, owner = self._lease(db, payload, identity)
        require(row["state"] == "funded" and now < row["deadline"], "lease-closed", 409)
        index = integer(payload["index"], 0, chunk_count(source["byteLength"]) - 1)
        chunk = decoded_bytes(payload["bytesBase64"], chunk_length(source["byteLength"], index))
        require(verify_lease_chunk(source["merkleRoot"], source["byteLength"], index, chunk, payload["proof"]), "lease-chunk-invalid")
        direction = "to-host" if owner else "to-owner"
        if db.execute("SELECT 1 FROM prs_lease_staging WHERE job_id=? AND chunk_index=? AND direction=?", (row["id"], index, direction)).fetchone():
            if not owner:
                db.execute("DELETE FROM prs_lease_retrievals WHERE job_id=? AND chunk_index=?", (row["id"], index))
            return {"staged": True, "index": index}
        if owner:
            require(spec.get("acceptedAt") is not None and row["result"] is None, "lease-upload-closed", 409)
            uploaded = db.execute("SELECT uploaded FROM prs_lease_transfers WHERE job_id=?", (row["id"],)).fetchone()[0]
            require(index == uploaded, "lease-upload-out-of-order", 409)
        else:
            require(db.execute("SELECT 1 FROM prs_lease_retrievals WHERE job_id=? AND chunk_index=?", (row["id"], index)).fetchone() is not None, "lease-retrieval-not-requested", 409)
        held = db.execute("SELECT count(*) FROM prs_lease_staging WHERE job_id=? AND direction=?", (row["id"], direction)).fetchone()[0]
        require(held < STAGING_WINDOW, "lease-staging-window-full", 409)
        db.execute("INSERT INTO prs_lease_staging VALUES (?,?,?,?,?,?)", (row["id"], index, direction, chunk, canonical(payload["proof"]), now))
        if owner:
            db.execute("UPDATE prs_lease_transfers SET uploaded=uploaded+1 WHERE job_id=?", (row["id"],))
        else:
            db.execute("DELETE FROM prs_lease_retrievals WHERE job_id=? AND chunk_index=?", (row["id"], index))
        return {"staged": True, "index": index}

    def fetch_staged(self, db, payload, identity, reference, now):
        exact(payload, {"jobId", "index"})
        row, spec, source, owner = self._lease(db, payload, identity)
        found = db.execute("SELECT bytes,proof FROM prs_lease_staging WHERE job_id=? AND chunk_index=? AND direction=?",
                           (row["id"], integer(payload["index"]), "to-owner" if owner else "to-host")).fetchone()
        require(found is not None, "lease-chunk-not-staged", 404)
        return {"index": payload["index"], "bytesBase64": base64.b64encode(found["bytes"]).decode("ascii"), "proof": json.loads(found["proof"])}

    def ack_staged(self, db, payload, identity, reference, now):
        """The receiver has the chunk durably; staging forgets it."""
        exact(payload, {"jobId", "index"})
        row, spec, source, owner = self._lease(db, payload, identity)
        direction = "to-owner" if owner else "to-host"
        removed = db.execute("DELETE FROM prs_lease_staging WHERE job_id=? AND chunk_index=? AND direction=?", (row["id"], integer(payload["index"]), direction)).rowcount
        if removed and direction == "to-host":
            db.execute("UPDATE prs_lease_transfers SET delivered=delivered+1 WHERE job_id=?", (row["id"],))
        return {"acknowledged": bool(removed), "index": payload["index"]}

    def request_retrieval(self, db, payload, identity, reference, now):
        """The owner asks its runner for stored chunks back during the lease."""
        exact(payload, {"jobId", "indices"})
        row, spec, source, owner = self._lease(db, payload, identity)
        require(owner, "lease-owner-required", 403)
        require(row["state"] == "funded" and row["result"] is not None, "lease-not-stored", 409)
        indices = payload["indices"]
        require(type(indices) is list and 1 <= len(indices) <= STAGING_WINDOW and len(set(indices)) == len(indices), "lease-retrieval-invalid")
        for index in indices:
            integer(index, 0, chunk_count(source["byteLength"]) - 1)
        pending = db.execute("SELECT count(*) FROM prs_lease_retrievals WHERE job_id=?", (row["id"],)).fetchone()[0]
        require(pending + len(indices) <= STAGING_WINDOW, "lease-staging-window-full", 409)
        for index in indices:
            db.execute("INSERT OR IGNORE INTO prs_lease_retrievals VALUES (?,?,?)", (row["id"], index, now))
        return {"requested": len(indices)}

    def lease_status(self, db, payload, identity, reference, now):
        exact(payload, {"jobId"})
        row, spec, source, owner = self._lease(db, payload, identity)
        progress = db.execute("SELECT uploaded,delivered FROM prs_lease_transfers WHERE job_id=?", (row["id"],)).fetchone()
        staged = lambda direction: [item[0] for item in db.execute("SELECT chunk_index FROM prs_lease_staging WHERE job_id=? AND direction=? ORDER BY chunk_index LIMIT ?", (row["id"], direction, STAGING_WINDOW))]
        status = {"jobId": row["id"], "state": row["state"], "chunkCount": chunk_count(source["byteLength"]), "uploaded": progress["uploaded"], "delivered": progress["delivered"], "window": STAGING_WINDOW}
        if owner:
            return {**status, "ready": staged("to-owner"), "pending": [item[0] for item in db.execute("SELECT chunk_index FROM prs_lease_retrievals WHERE job_id=? ORDER BY chunk_index", (row["id"],))]}
        return {**status, "staged": staged("to-host"), "retrievals": [item[0] for item in db.execute("SELECT chunk_index FROM prs_lease_retrievals WHERE job_id=? ORDER BY chunk_index LIMIT ?", (row["id"], STAGING_WINDOW))]}

    def failed_since(self, db, operator_id, since):
        """Whether the operator had a proven failure (a lapse or a dispute) at or after `since`."""
        passports = self._operator_passports(db, operator_id)
        if not passports:
            return False
        marks = ",".join("?" * len(passports))
        for row in db.execute(f"SELECT id,state,deadline,spec,result FROM currency_jobs WHERE worker IN ({marks})", passports):
            lapse = json.loads(row["spec"])["job"].get("lapsed")
            if (lapse and lapse["at"] >= since) or (row["deadline"] >= since and self._disputed(db, row)):
                return True
        return False

    def release_held(self, db, now):
        """Return held-back pay once its time is up, or remove it if the host failed meanwhile."""
        for output in db.execute("SELECT output_id,owner,amount,asset,escrow_job FROM currency_outputs WHERE escrow_job LIKE 'held:%' AND spent_by IS NULL").fetchall():
            job_id = output["escrow_job"][len("held:"):]
            job = db.execute("SELECT j.spec,t.created_at FROM currency_jobs j JOIN currency_transactions t ON t.transaction_id=j.settlement_id WHERE j.id=?", (job_id,)).fetchone()
            if job is None:
                continue
            paid_at, held = job["created_at"], json.loads(job["spec"]).get("heldBack") or {}
            if now < paid_at + held.get("ms", 0):
                continue
            if self.failed_since(db, self.service._operator(output["owner"])["operatorId"], paid_at):
                self.service._commit(db, "trust.forfeit", [output["output_id"]], [], job_id, now, burn={output["asset"]: output["amount"]})
            else:
                self.service._commit(db, "trust.release", [output["output_id"]],
                                     [{"owner": output["owner"], "amount": str(output["amount"]), "asset": output["asset"], "escrowJob": None}], job_id, now)

    def _release_unworked(self, db, job_id):
        """Nothing was delivered or paid, so the same work may be funded for another worker."""
        db.execute("DELETE FROM prs_work_claims WHERE job_id=?", (job_id,))
        db.execute("DELETE FROM prs_storage_leases WHERE job_id=?", (job_id,))
        db.execute("DELETE FROM currency_intervals WHERE job_id=?", (job_id,))
        db.execute("DELETE FROM prs_lease_staging WHERE job_id=?", (job_id,))
        db.execute("DELETE FROM prs_lease_retrievals WHERE job_id=?", (job_id,))

    def validate_result(self, db, payload, spec, limit):
        require("acceptBy" not in spec or spec.get("acceptedAt") is not None, "resource-assignment-not-accepted", 409)
        if spec.get("transfer") == "staging":
            delivered = db.execute("SELECT delivered FROM prs_lease_transfers WHERE job_id=?", (spec["jobId"],)).fetchone()
            require(delivered is not None and delivered[0] == chunk_count(json.loads(spec["inputCanonical"])["byteLength"]), "lease-transfer-incomplete", 409)
        row = db.execute("SELECT receipt FROM prs_delivery_ranges WHERE job_id=?", (spec["jobId"],)).fetchone()
        receipt = json.loads(row[0]) if row and row[0] else None
        return resource_result(payload, spec, limit, receipt)

    def delivery(self, db, payload, identity, reference, now):
        exact(payload, {"jobId", "assignmentEpoch", "deliveryId", "chunkId", "offset", "length", "inputDigest"})
        integer(payload["offset"], 0, 65535); integer(payload["length"], 1, 65536)
        digest_id(payload["jobId"])
        row = db.execute("SELECT * FROM currency_jobs WHERE id=?", (payload["jobId"],)).fetchone()
        require(row is not None, "job-not-found", 404)
        spec = json.loads(row["spec"])["job"]
        require(spec["workloadKind"] == "net-verified-chunk-v1", "delivery-job-required")
        value = json.loads(spec["inputCanonical"])
        require(identity["passportId"] == value["destinationPassportId"], "delivery-endpoint-required", 403)
        require(all(payload[key] == spec[key] for key in ("jobId", "assignmentEpoch", "inputDigest")) and all(payload[key] == value[key] for key in ("deliveryId", "chunkId", "offset", "length")), "delivery-binding-invalid")
        existing = db.execute("SELECT receipt FROM prs_delivery_ranges WHERE job_id=?", (row["id"],)).fetchone()
        require(existing is not None, "delivery-not-funded", 409)
        if existing[0]:
            return {"deliveryReceipt": json.loads(existing[0])}
        require(row["state"] == "funded" and now < row["deadline"], "delivery-closed", 409)
        body = {"format": "particle-resource-delivery-receipt-v1", "networkId": self.service.config.network_id, **payload, "destinationPassportId": identity["passportId"], "acceptedAt": now}
        receipt = self._signed(body, "particle-resource.delivery.signature")
        db.execute("UPDATE prs_delivery_ranges SET receipt=? WHERE job_id=?", (canonical(receipt), row["id"]))
        return {"deliveryReceipt": receipt}

    def _storage(self, db, payload, identity):
        row, terms = self.service._job(db, payload, identity)
        require(row["worker"] == identity["passportId"] and terms["job"]["workloadKind"] in STORAGE_KINDS, "storage-worker-required", 403)
        lease = db.execute("SELECT * FROM prs_storage_leases WHERE job_id=?", (row["id"],)).fetchone()
        require(lease is not None, "storage-lease-missing", 409)
        return row, terms, lease

    def challenge(self, db, payload, identity, reference, now):
        exact(payload, {"jobId"})
        row, terms, lease = self._storage(db, payload, identity)
        checks = terms["job"].get("storageChecks", 2)
        if lease["stage"] >= checks:
            return {"available": False, "retentionComplete": True, "retryAfterMs": 0}
        require(row["state"] == "funded" and row["result"] is not None and now < row["deadline"], "storage-challenge-closed", 409)
        final = lease["stage"] == checks - 1
        if not final:
            require(now < lease["retain_until"], "storage-intermediate-missed", 409)
        due = lease["retain_until"] if final else lease["intermediate_at"]
        if now < due:
            return {"available": False, "retryAfterMs": 100}
        previous = db.execute("SELECT body FROM prs_storage_challenges WHERE job_id=? AND stage=?", (row["id"], lease["stage"])).fetchone()
        if previous:
            body = json.loads(previous[0])
            require(now < body["expiresAt"], "storage-challenge-expired", 409)
            return {"available": True, "challenge": body}
        source = json.loads(terms["job"]["inputCanonical"])
        if terms["job"]["workloadKind"] == LEASE_KIND:
            # One random whole chunk, proven against the committed root.
            body = {"jobId": row["id"], "nonce": secrets.token_hex(32), "index": secrets.randbelow(chunk_count(source["byteLength"])),
                    "issuedAt": now, "expiresAt": min(now + 10000, row["deadline"], row["deadline"] if final else lease["retain_until"]), "retainUntil": lease["retain_until"]}
        else:
            length = min(source["byteLength"], 1024)
            body = {"jobId": row["id"], "nonce": secrets.token_hex(32), "offset": secrets.randbelow(source["byteLength"] - length + 1), "length": length,
                    "issuedAt": now, "expiresAt": min(now + 5000, row["deadline"], row["deadline"] if final else lease["retain_until"]), "retainUntil": lease["retain_until"]}
        body["challengeId"] = content_id(body, "particle-resource.storage-challenge", "particle-resource-storage-challenge-v1")
        db.execute("INSERT INTO prs_storage_challenges VALUES (?,?,?,?,NULL)", (body["challengeId"], row["id"], lease["stage"], canonical(body)))
        return {"available": True, "challenge": body}

    def challenge_result(self, db, payload, identity, reference, now):
        exact(payload, {"jobId", "assignmentEpoch", "challengeId", "bytesBase64"}, {"proof"})
        row, terms, lease = self._storage(db, payload, identity)
        require(("proof" in payload) == (terms["job"]["workloadKind"] == LEASE_KIND), "storage-proof-shape")
        require(payload["assignmentEpoch"] == terms["job"]["assignmentEpoch"], "storage-assignment-mismatch")
        digest_id(payload["challengeId"])
        challenge = db.execute("SELECT * FROM prs_storage_challenges WHERE id=? AND job_id=?", (payload["challengeId"], row["id"])).fetchone()
        require(challenge is not None, "storage-challenge-not-issued", 403)
        checks = terms["job"].get("storageChecks", 2)
        if challenge["response"]:
            require(json.loads(challenge["response"]) == payload, "storage-response-conflict", 409)
            return {"accepted": True, "retentionComplete": lease["stage"] >= checks}
        body = json.loads(challenge["body"])
        require(row["state"] == "funded" and challenge["stage"] == lease["stage"] and now < body["expiresAt"], "storage-response-late", 409)
        source = json.loads(terms["job"]["inputCanonical"])
        if terms["job"]["workloadKind"] == LEASE_KIND:
            chunk = decoded_bytes(payload["bytesBase64"], chunk_length(source["byteLength"], body["index"]))
            require(verify_lease_chunk(source["merkleRoot"], source["byteLength"], body["index"], chunk, payload["proof"]), "storage-response-invalid")
        else:
            expected = decoded_bytes(source["bytesBase64"])[body["offset"]:body["offset"] + body["length"]]
            require(decoded_bytes(payload["bytesBase64"], body["length"]) == expected, "storage-response-invalid")
        db.execute("UPDATE prs_storage_challenges SET response=? WHERE id=?", (canonical(payload), challenge["id"]))
        db.execute("UPDATE prs_storage_leases SET stage=stage+1 WHERE job_id=?", (row["id"],))
        stage = lease["stage"] + 1
        if stage < checks - 1:
            # The next check's time is drawn only now, so a host cannot plan around it.
            db.execute("UPDATE prs_storage_leases SET intermediate_at=? WHERE job_id=?",
                       (next_check(terms["job"]["fundedAt"], source["retentionMs"], checks, stage), row["id"]))
        complete = stage == checks
        if complete:
            self.service._settle(db, {"jobId": row["id"]}, identity, reference, now)
        return {"accepted": True, "retentionComplete": complete}

    def retention_ready(self, db, spec):
        if spec["workloadKind"] not in STORAGE_KINDS:
            return True
        row = db.execute("SELECT stage FROM prs_storage_leases WHERE job_id=?", (spec["jobId"],)).fetchone()
        return row is not None and row[0] >= spec.get("storageChecks", 2)

    def expire(self, db, now):
        # Undelivered jobs are refunded next. Record the worker's lapse, and free
        # the work claims of offers nobody accepted so the work can go elsewhere.
        for row in db.execute("SELECT id,spec,result FROM currency_jobs WHERE state='funded' AND refund_at<=?", (now,)).fetchall():
            terms = json.loads(row["spec"])
            spec = terms["job"]
            if not (terms.get("resourceClassId") or "acceptBy" in spec) or row["result"] is not None or spec.get("declined") or spec.get("lapsed"):
                continue
            unaccepted = "acceptBy" in spec and spec.get("acceptedAt") is None
            spec["lapsed"] = {"kind": "acceptance" if unaccepted else "delivery", "at": now}
            db.execute("UPDATE currency_jobs SET spec=? WHERE id=?", (canonical(terms), row["id"]))
            if unaccepted:
                self._release_unworked(db, row["id"])
        rows = db.execute("SELECT id,body FROM prs_resource_quotes WHERE state='open' AND expires_at<=?", (now,)).fetchall()
        for row in rows:
            terms = json.loads(row["body"])
            if "exchangeQuoteId" in terms:
                self.service.exchange.cancel_quote(db, terms["exchangeQuoteId"])
        db.execute("UPDATE prs_resource_quotes SET state='expired' WHERE state='open' AND expires_at<=?", (now,))
        db.execute("UPDATE prs_resource_offers SET state='expired' WHERE state='open' AND expires_at<=?", (now,))
        # Staged lease data never outlives its job.
        db.execute("DELETE FROM prs_lease_staging WHERE job_id IN (SELECT id FROM currency_jobs WHERE state NOT IN ('funded','disputed'))")
        db.execute("DELETE FROM prs_lease_retrievals WHERE job_id IN (SELECT id FROM currency_jobs WHERE state NOT IN ('funded','disputed'))")
        db.execute("DELETE FROM prs_capacity_reservations WHERE quote_id IN (SELECT q.id FROM prs_resource_quotes q LEFT JOIN currency_jobs j ON j.id=q.job_id WHERE q.state IN ('expired','cancelled') OR j.state IN ('settled','refunded'))")

    def dispatch(self, db, payload, identity, reference, now, action):
        local = {"resources.catalog": self.catalog, "resources.heartbeat": self.heartbeat, "resources.offer": self.offer,
                 "resources.withdraw": self.withdraw, "resources.quote": self.quote, "resources.submit": self.fund,
                 "resources.assignments": self.assignments, "resources.delivery": self.delivery,
                 "resources.challenge": self.challenge, "resources.challengeResult": self.challenge_result,
                 "resources.accept": self.accept, "resources.decline": self.decline,
                 "resources.runnerPolicy": self.runner_policy, "resources.setRunnerPolicy": self.set_runner_policy,
                 "resources.stageChunk": self.stage_chunk, "resources.fetchStaged": self.fetch_staged, "resources.ackStaged": self.ack_staged,
                 "resources.requestRetrieval": self.request_retrieval, "resources.leaseStatus": self.lease_status,
                 "resources.leaseTransfer": self.lease_transfer}
        shared = {"resources.status": self.service._job_status, "resources.result": self.service._result,
                  "resources.evidence": self.service._evidence, "resources.settle": self.service._settle,
                  "resources.cancel": self.service._cancel, "resources.refund": self.service._refund}
        if action in shared:
            row, terms = self.service._job(db, payload, identity)
            require(bool(terms.get("resourceClassId")), "resource-job-required")
        handler = local.get(action) or shared.get(action)
        require(handler is not None, "resource-action-unsupported")
        return handler(db, payload, identity, reference, now)

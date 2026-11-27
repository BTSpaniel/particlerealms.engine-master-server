# SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha
"""Issuer-funded demand allowances; quote holds and lifetime attempts are durable.

An authenticated sponsor authorizes a bounded application/session. The service
does not infer useful demand from traffic, friendships, or successful computation.
Allowances hold existing outputs and never create currency or delegate raw signing.
"""
import json

from .contracts import canonical, content_id, digest_id, exact, identifier, integer, require, units
from .resource_schema import Migration, ColumnSpec


DEMAND_MIGRATION = Migration(
    migration_id="0004_particle_demand_budgets",
    description="Prefunded issuer demand budgets and cumulative child reservations",
    statements=(
        "CREATE TABLE currency_demand_budgets (id TEXT PRIMARY KEY, owner TEXT NOT NULL, state TEXT NOT NULL CHECK(state IN ('open','closed','expired')), expires_at INTEGER NOT NULL, body TEXT NOT NULL, transaction_id TEXT NOT NULL REFERENCES currency_transactions(transaction_id), close_transaction_id TEXT REFERENCES currency_transactions(transaction_id))",
        "CREATE TABLE currency_budget_quotes (quote_id TEXT PRIMARY KEY, budget_id TEXT NOT NULL REFERENCES currency_demand_budgets(id), job_id TEXT NOT NULL UNIQUE, kind TEXT NOT NULL CHECK(kind IN ('compute','resources')), amount INTEGER NOT NULL CHECK(amount>0), units INTEGER NOT NULL CHECK(units>0), expires_at INTEGER NOT NULL, state TEXT NOT NULL CHECK(state IN ('quoted','funded','settled','refunded','expired','cancelled')))",
        "CREATE INDEX currency_budget_owner ON currency_demand_budgets(owner,state)",
        "CREATE INDEX currency_budget_reservations ON currency_budget_quotes(budget_id,state)",
        "CREATE INDEX currency_budget_quote_expiry ON currency_budget_quotes(state,expires_at)",
        "CREATE INDEX currency_budget_expiry ON currency_demand_budgets(state,expires_at)",
        "CREATE INDEX currency_admission_controller ON currency_admissions(operator_id,passport_id)",
        "CREATE INDEX currency_native_quote_owner ON currency_quotes(owner,expires_at,job_id)",
        "CREATE INDEX currency_resource_quote_owner ON prs_resource_quotes(owner,state,expires_at)",
        "CREATE INDEX currency_exchange_quote_owner ON prs_exchange_quotes(owner,state,expires_at)",
        "CREATE TABLE currency_quote_attempts (owner TEXT NOT NULL, request_digest TEXT NOT NULL, issued_at INTEGER NOT NULL, PRIMARY KEY(owner,request_digest))",
        "CREATE INDEX currency_quote_attempt_time ON currency_quote_attempts(issued_at,owner)",
    ),
    required_columns={"currency_demand_budgets": {"id": ColumnSpec("TEXT", primary_key=True)},
                      "currency_budget_quotes": {"amount": ColumnSpec("INTEGER", not_null=True)}},
    required_unique_keys={"currency_budget_quotes": (("job_id",),)},
)


def validate_sponsorship(value, applications):
    if value is None:
        return
    exact(value, {"format", "applicationIds", "maximumOpenBudgets", "maximumDurationMs"})
    require(value["format"] == "particle-sponsorship-policy-v1", "sponsorship-policy-format")
    ids = value["applicationIds"]
    require(type(ids) is list and 1 <= len(ids) <= 128, "sponsorship-applications-invalid")
    for item in ids:
        identifier(item)
    require(len(ids) == len(set(ids)) and set(ids) <= {item["applicationId"] for item in applications}, "sponsorship-applications-invalid")
    integer(value["maximumOpenBudgets"], 1, 1000)
    integer(value["maximumDurationMs"], 1000, 2592000000)


class DemandBudgets:
    def __init__(self, service):
        self.service = service

    @property
    def policy(self):
        return self.service.config.policy.get("sponsorship")

    @staticmethod
    def escrow(budget_id):
        return "budget:" + budget_id

    def _budget(self, db, budget_id, owner=None):
        digest_id(budget_id)
        row = db.execute("SELECT * FROM currency_demand_budgets WHERE id=?", (budget_id,)).fetchone()
        require(row is not None and (owner is None or row["owner"] == owner), "demand-budget-not-authorized", 403)
        return row, json.loads(row["body"])

    def _open(self, db, budget_id, owner, now):
        row, body = self._budget(db, budget_id, owner)
        require(row["state"] == "open" and now < row["expires_at"], "demand-budget-closed", 409)
        require(self.policy is not None and body["applicationId"] in self.policy["applicationIds"], "sponsorship-disabled", 403)
        return row, body

    def _outputs(self, db, budget_id):
        return db.execute("SELECT * FROM currency_outputs WHERE escrow_job=? AND spent_by IS NULL", (self.escrow(budget_id),)).fetchall()

    def _usage(self, db, budget_id, now):
        rows = db.execute("SELECT * FROM currency_budget_quotes WHERE budget_id=?", (budget_id,)).fetchall()
        held = [row for row in rows if row["state"] == "quoted" and now < row["expires_at"]]
        attempted = [row for row in rows if row["state"] in ("funded", "settled", "refunded")]
        return held, attempted

    def create(self, db, payload, identity, reference, now):
        require(self.policy is not None and self.service.config.compute_enabled, "sponsorship-disabled", 403)
        exact(payload, {"format", "applicationId", "accordTaskId", "sessionId", "resourceClassId", "assetId", "maximumAmount", "maximumUnits", "maximumJobs", "maximumJobAmount", "expiresAt"})
        require(payload["format"] == "particle-demand-budget-v1", "demand-budget-format")
        for field in ("applicationId", "sessionId", "resourceClassId", "assetId"):
            identifier(payload[field])
        digest_id(payload["accordTaskId"])
        owner = identity["passportId"]
        application = next((item for item in self.service.config.policy["applications"] if item["applicationId"] == payload["applicationId"]), None)
        require(application is not None and payload["applicationId"] in self.policy["applicationIds"] and owner in application["requesterPassportIds"] and payload["accordTaskId"] in application["accordTaskIds"], "application-demand-not-authorized", 403)
        maximum, limit = units(payload["maximumAmount"]), units(payload["maximumJobAmount"])
        units(payload["maximumUnits"]); integer(payload["maximumJobs"], 1, 1000000)
        require(limit <= maximum, "demand-job-limit-exceeds-budget")
        integer(payload["expiresAt"], now + 1000, now + self.policy["maximumDurationMs"])
        self.service.assets.get(db, payload["assetId"])
        operator = self.service._operator(owner)["operatorId"]
        persisted = db.execute("SELECT operator_id FROM currency_admissions WHERE passport_id=?", (owner,)).fetchone()
        if persisted:
            operator = persisted[0]
        count = db.execute("SELECT count(*) FROM currency_demand_budgets b LEFT JOIN currency_admissions a ON a.passport_id=b.owner WHERE b.state='open' AND b.expires_at>? AND (b.owner=? OR a.operator_id=?)", (now, owner, operator)).fetchone()[0]
        require(count < self.policy["maximumOpenBudgets"], "demand-budget-count-limit", 409)
        body = {**payload, "owner": owner, "reference": reference, "issuedAt": now}
        budget_id = content_id(body, "particle-currency.demand-budget", "particle-demand-budget-v1")
        inputs, change = self.service._select(db, owner, maximum, payload["assetId"])
        outputs = [{"owner": owner, "amount": str(maximum), "asset": payload["assetId"], "escrowJob": self.escrow(budget_id)}]
        if change:
            outputs.append({"owner": owner, "amount": str(change), "asset": payload["assetId"], "escrowJob": None})
        receipt = self.service._commit(db, "demand.budgetFund", inputs, outputs, budget_id, now)
        db.execute("INSERT INTO currency_demand_budgets VALUES (?,?,'open',?,?,?,NULL)", (budget_id, owner, payload["expiresAt"], canonical(body), receipt["body"]["transactionId"]))
        return {"budgetId": budget_id, "budget": body, "receipt": receipt}

    def guard_quote(self, db, payload, identity, now):
        pin = identity.get("_demandBudget")
        required = self.policy is not None and payload["applicationId"] in self.policy["applicationIds"]
        require(not required or pin is not None, "demand-budget-required", 403)
        if pin is None:
            return
        _, budget = self._open(db, pin["budgetId"], identity["passportId"], now)
        require(pin["sessionId"] == budget["sessionId"] and payload["applicationId"] == budget["applicationId"] and payload["accordTaskId"] == budget["accordTaskId"], "demand-budget-scope-mismatch", 403)
        resource = payload.get("resourceClassId", payload.get("workloadKind"))
        require(resource == budget["resourceClassId"], "demand-budget-resource-mismatch", 403)
        require(payload.get("sessionId", budget["sessionId"]) == budget["sessionId"], "demand-budget-session-mismatch", 403)
        if "resourceClassId" in payload:
            require(payload.get("paymentAssetId") == payload.get("settlementAssetId", self.service.config.asset["id"]) == budget["assetId"], "demand-budget-conversion-forbidden", 403)
        else:
            require(budget["assetId"] == self.service.config.asset["id"], "demand-budget-asset-mismatch", 403)

    def require_quote_funds(self, db, identity, asset, amount, now):
        pin = identity.get("_demandBudget")
        if pin is None:
            return self.service.exchange.require_quote_funds(db, identity["passportId"], asset, amount, now)
        _, budget = self._open(db, pin["budgetId"], identity["passportId"], now)
        require(asset == budget["assetId"], "demand-budget-asset-mismatch", 403)
        held, _ = self._usage(db, pin["budgetId"], now)
        balance = sum(row["amount"] for row in self._outputs(db, pin["budgetId"]))
        require(amount <= units(budget["maximumJobAmount"]) and amount + sum(row["amount"] for row in held) <= balance, "demand-budget-amount-exhausted", 409)

    def quote(self, db, payload, identity, reference, now):
        exact(payload, {"budgetId", "kind", "request"})
        require(payload["kind"] in ("compute", "resources"), "demand-kind-invalid")
        _, budget = self._open(db, payload["budgetId"], identity["passportId"], now)
        actor = {**identity, "_demandBudget": {"budgetId": payload["budgetId"], "sessionId": budget["sessionId"]}}
        require(type(payload["request"]) is dict and {"applicationId", "accordTaskId"} <= payload["request"].keys(), "demand-request-invalid")
        self.guard_quote(db, payload["request"], actor, now)
        handler = self.service._quote if payload["kind"] == "compute" else self.service.resources.quote
        result = handler(db, payload["request"], actor, reference, now)
        amount = units(result["totalAmount"])
        self.require_quote_funds(db, actor, budget["assetId"], amount, now)
        spec = result["job"]
        count = units(spec.get("units", "1")) if payload["kind"] == "resources" else (max(1, len(json.loads(spec["inputCanonical"])["operations"])) if spec["mode"] == "batch" else units(spec["tickEnd"]) - units(spec["tickStart"], allow_zero=True))
        held, attempted = self._usage(db, payload["budgetId"], now)
        require(len(held) + len(attempted) < budget["maximumJobs"], "demand-budget-jobs-exhausted", 409)
        require(sum(row["units"] for row in held + attempted) + count <= units(budget["maximumUnits"]), "demand-budget-units-exhausted", 409)
        expiry = min(result["expiresAt"], budget["expiresAt"])
        db.execute("INSERT INTO currency_budget_quotes VALUES (?,?,?,?,?,?,?,'quoted')", (result["quoteId"], payload["budgetId"], spec["jobId"], payload["kind"], amount, count, expiry))
        return {**result, "expiresAt": expiry, "demandBudget": actor["_demandBudget"]}

    def funding_inputs(self, db, identity, terms, quote_id, now):
        asset = terms.get("settlementAssetId", self.service.config.asset["id"])
        amount = units(terms["totalAmount"])
        pin = terms.get("demandBudget")
        if pin is None:
            inputs, change = self.service._select(db, identity["passportId"], amount, asset)
            return inputs, change, None
        _, budget = self._open(db, pin["budgetId"], identity["passportId"], now)
        row = db.execute("SELECT * FROM currency_budget_quotes WHERE quote_id=?", (quote_id,)).fetchone()
        require(row is not None and row["budget_id"] == pin["budgetId"] and row["job_id"] == terms["job"]["jobId"] and row["state"] == "quoted" and now < row["expires_at"] and row["amount"] == amount and asset == budget["assetId"], "demand-budget-quote-invalid", 409)
        outputs = self._outputs(db, pin["budgetId"])
        total = sum(item["amount"] for item in outputs)
        require(total >= amount, "demand-budget-amount-exhausted", 409)
        return [item["output_id"] for item in outputs], total - amount, self.escrow(pin["budgetId"])

    def funded(self, db, terms, quote_id, job_id, now):
        if terms.get("demandBudget"):
            require(db.execute("UPDATE currency_budget_quotes SET state='funded' WHERE quote_id=? AND job_id=? AND state='quoted'", (quote_id, job_id)).rowcount == 1, "demand-budget-quote-invalid", 409)

    def submit(self, db, payload, identity, reference, now):
        exact(payload, {"quoteId"}); digest_id(payload["quoteId"])
        row = db.execute("SELECT q.kind,b.owner FROM currency_budget_quotes q JOIN currency_demand_budgets b ON b.id=q.budget_id WHERE q.quote_id=?", (payload["quoteId"],)).fetchone()
        require(row is not None and row["owner"] == identity["passportId"], "demand-budget-quote-not-authorized", 403)
        handler = self.service._fund if row["kind"] == "compute" else self.service.resources.fund
        return handler(db, payload, identity, reference, now)

    def status(self, db, payload, identity, reference, now):
        exact(payload, {"budgetId"})
        row, body = self._budget(db, payload["budgetId"], identity["passportId"])
        held, attempted = self._usage(db, row["id"], now)
        available = sum(item["amount"] for item in self._outputs(db, row["id"]))
        reserved = sum(item["amount"] for item in held)
        return {"budgetId": row["id"], "budget": body, "state": row["state"], "availableAmount": str(available - reserved), "reservedAmount": str(reserved), "fundedAmount": str(sum(item["amount"] for item in attempted if item["state"] == "funded")), "spentAmount": str(sum(item["amount"] for item in attempted if item["state"] == "settled")), "attemptedJobs": len(attempted), "attemptedUnits": str(sum(item["units"] for item in attempted))}

    def completed(self, db, job_id, state):
        require(state in ("settled", "refunded"), "demand-completion-state")
        db.execute("UPDATE currency_budget_quotes SET state=? WHERE job_id=? AND state='funded'", (state, job_id))

    def refund_escrow(self, db, job_id, now):
        row = db.execute("SELECT b.id,b.state,b.expires_at FROM currency_demand_budgets b JOIN currency_budget_quotes q ON q.budget_id=b.id WHERE q.job_id=?", (job_id,)).fetchone()
        return self.escrow(row["id"]) if row and row["state"] == "open" and now < row["expires_at"] else None

    def close(self, db, payload, identity, reference, now):
        exact(payload, {"budgetId"})
        row, _ = self._budget(db, payload["budgetId"], identity["passportId"])
        return self._close(db, row, now, "closed")

    def _close(self, db, row, now, state):
        if row["state"] != "open":
            return {"budgetId": row["id"], "state": row["state"], **({"receipt": self.service._receipt(db, row["close_transaction_id"])} if row["close_transaction_id"] else {})}
        for quote in db.execute("SELECT * FROM currency_budget_quotes WHERE budget_id=? AND state='quoted'", (row["id"],)).fetchall():
            if quote["kind"] == "resources":
                db.execute("UPDATE prs_resource_quotes SET state='cancelled' WHERE id=? AND state='open'", (quote["quote_id"],))
                db.execute("DELETE FROM prs_capacity_reservations WHERE quote_id=?", (quote["quote_id"],))
            else:
                db.execute("UPDATE currency_quotes SET expires_at=min(expires_at,?) WHERE id=? AND job_id IS NULL", (now, quote["quote_id"],))
        db.execute("UPDATE currency_budget_quotes SET state='cancelled' WHERE budget_id=? AND state='quoted'", (row["id"],))
        inventory = self._outputs(db, row["id"])
        receipt = None
        if inventory:
            receipt = self.service._commit(db, "demand.budgetRefund", [item["output_id"] for item in inventory], [{"owner": row["owner"], "amount": str(sum(item["amount"] for item in inventory)), "asset": inventory[0]["asset"], "escrowJob": None}], row["id"], now)
        db.execute("UPDATE currency_demand_budgets SET state=?,close_transaction_id=? WHERE id=?", (state, receipt["body"]["transactionId"] if receipt else None, row["id"]))
        return {"budgetId": row["id"], "state": state, **({"receipt": receipt} if receipt else {})}

    def expire(self, db, now):
        for quote in db.execute("SELECT * FROM currency_budget_quotes WHERE state='quoted' AND expires_at<=?", (now,)).fetchall():
            if quote["kind"] == "resources":
                db.execute("UPDATE prs_resource_quotes SET state='expired' WHERE id=? AND state='open'", (quote["quote_id"],))
                db.execute("DELETE FROM prs_capacity_reservations WHERE quote_id=?", (quote["quote_id"],))
            else:
                db.execute("UPDATE currency_quotes SET expires_at=min(expires_at,?) WHERE id=? AND job_id IS NULL", (now, quote["quote_id"],))
        db.execute("UPDATE currency_budget_quotes SET state='expired' WHERE state='quoted' AND expires_at<=?", (now,))
        for row in db.execute("SELECT * FROM currency_demand_budgets WHERE state='open' AND expires_at<=?", (now,)).fetchall():
            self._close(db, row, now, "expired")

    def dispatch(self, db, payload, identity, reference, now, action):
        handler = {"demand.createBudget": self.create, "demand.quote": self.quote, "demand.submit": self.submit, "demand.status": self.status, "demand.closeBudget": self.close}.get(action)
        require(handler is not None, "demand-action-not-supported")
        return handler(db, payload, identity, reference, now)

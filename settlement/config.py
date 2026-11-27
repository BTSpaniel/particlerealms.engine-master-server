# SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha
"""Closed deployment policy. There are no default funds, prices or operators."""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import os

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from .contracts import exact, identifier, passport_id, digest_id, integer, units, require, content_id

MODES = ("batch", "session", "islands", "regions")


@dataclass(frozen=True)
class SettlementConfig:
    network_id: str
    database_path: Path
    private_key: object
    asset: dict
    treasury_passport_id: str
    genesis_amount: str
    policy: dict
    operators: tuple
    transfers_enabled: bool = False
    compute_enabled: bool = False
    prs: dict | None = None
    storage_limit_bytes: int = 1500000000
    recovery_reserve_bytes: int = 134217728
    min_free_bytes: int = 20000000000
    pricing_policy: dict | None = None
    bridges: tuple = ()
    network_policies: tuple = ()
    pricing_controllers: tuple = ()

    def __post_init__(self):
        from .pricing import validate_pricing
        validate_pricing(self.pricing_policy)
        require(type(self.network_policies) in (tuple, list) and len(self.network_policies) <= 64, "network-policies-invalid")
        seen_networks = set()
        for entry in self.network_policies:
            exact(entry, {"networkId", "pricingPolicy"})
            network = identifier(entry["networkId"])
            require(network not in seen_networks, "network-policy-duplicate")
            seen_networks.add(network)
            require(type(entry["pricingPolicy"]) is dict, "network-pricing-policy-required")
            validate_pricing(entry["pricingPolicy"])
            require(network != self.network_id or self.pricing_policy is None or entry["pricingPolicy"] == self.pricing_policy,
                    "primary-network-pricing-conflict")
        require(type(self.pricing_controllers) in (tuple, list) and len(self.pricing_controllers) <= 64, "pricing-controllers-invalid")
        controlled_networks = set()
        for entry in self.pricing_controllers:
            exact(entry, {"networkId", "passportIds"})
            network = identifier(entry["networkId"])
            require(network in self.network_pricing_policies and network not in controlled_networks, "pricing-controller-network-invalid")
            controlled_networks.add(network)
            owners = entry["passportIds"]
            require(type(owners) in (tuple, list) and len(owners) <= 16, "pricing-controller-passports-invalid")
            for owner in owners:
                passport_id(owner)
            require(len(set(owners)) == len(owners), "pricing-controller-duplicate")
        from .bridges import validate_bridges
        validate_bridges(self.bridges)
        from .storage_budget import LedgerStorageBudget
        LedgerStorageBudget(self.database_path, self.storage_limit_bytes, self.recovery_reserve_bytes, self.min_free_bytes)
        from .resource_policy import validate_prs
        validate_prs(self.prs, self.asset, self.operators)
        identifier(self.network_id)
        exact(self.asset, {"format", "id", "displayName", "symbol", "decimals"})
        require(self.asset["format"] == "particle-currency-asset-v1" and type(self.asset["displayName"]) is str and 1 <= len(self.asset["displayName"]) <= 128, "asset-manifest-invalid")
        identifier(self.asset["id"]); identifier(self.asset["symbol"]); integer(self.asset["decimals"], 0, 18)
        passport_id(self.treasury_passport_id); units(self.genesis_amount)
        require(isinstance(self.private_key, ec.EllipticCurvePrivateKey) and isinstance(self.private_key.curve, ec.SECP256R1), "service-p256-key-required")
        exact(self.policy, {"modes", "applications", "runtimeManifestDigest", "maximumInputBytes", "maximumPendingJobs", "maximumHeartbeatMs"}, {"hostingProfiles", "hostingEnvironment", "verification", "sponsorship", "evidencePolicy", "reservations", "leases", "issuance"})
        if "leases" in self.policy:
            # Live hosting waits for the chosen host to accept before a session can start.
            integer(exact(self.policy["leases"], {"acceptTtlMs"})["acceptTtlMs"], 1000, 300000)
        require(self.policy.get("hostingEnvironment", "production") in ("production", "qualification"), "hosting-environment-invalid")
        digest_id(self.policy["runtimeManifestDigest"])
        integer(self.policy["maximumInputBytes"], 1, 98304)
        integer(self.policy["maximumPendingJobs"], 1, 1000)
        integer(self.policy["maximumHeartbeatMs"], 1000, 300000)
        profiles = self.policy.get("hostingProfiles", {})
        require(type(profiles) is dict and len(profiles) <= 128, "hosting-profiles-invalid")
        from .hosting import REALM_LIVE_MAXIMUM_TICKS, REALM_LIVE_RUNTIME_DIGEST
        for runtime, profile in profiles.items():
            digest_id(runtime)
            exact(profile, {"modes", "qualificationDigest", "maximumLatencyMs", "maximumTicks"})
            require(type(profile["modes"]) is list and all(type(mode) is str for mode in profile["modes"]) and set(profile["modes"]) <= {"session", "islands", "regions"}, "hosting-profile-modes-invalid")
            digest_id(profile["qualificationDigest"])
            # Realm hosting runs long intervals checked at random windows; physics renews within 600 ticks.
            integer(profile["maximumLatencyMs"], 1, 60000)
            integer(profile["maximumTicks"], 1, REALM_LIVE_MAXIMUM_TICKS if runtime == REALM_LIVE_RUNTIME_DIGEST else 600)
        require(type(self.policy["modes"]) is dict and set(self.policy["modes"]) <= set(MODES), "host-modes-invalid")
        for mode in self.policy["modes"].values():
            exact(mode, {"workerAmount", "verifierAmount", "deadlineMs", "refundDelayMs", "quoteTtlMs", "maximumLatencyMs"})
            require(units(mode["workerAmount"]) + 2 * units(mode["verifierAmount"]) <= 2**63 - 1, "price-overflow")
            integer(mode["deadlineMs"], 1000, 86400000)
            integer(mode["refundDelayMs"], 1000, 86400000)
            integer(mode["quoteTtlMs"], 1000, 300000)
            integer(mode["maximumLatencyMs"], 1, 60000)
        require(type(self.policy["applications"]) is list and len(self.policy["applications"]) <= 128, "applications-invalid")
        application_ids = set()
        for application in self.policy["applications"]:
            exact(application, {"applicationId", "requesterPassportIds", "accordTaskIds"})
            identifier(application["applicationId"])
            require(application["applicationId"] not in application_ids, "application-duplicate")
            application_ids.add(application["applicationId"])
            require(type(application["requesterPassportIds"]) is list and len(application["requesterPassportIds"]) <= 1024, "application-requesters-invalid")
            require(type(application["accordTaskIds"]) is list and len(application["accordTaskIds"]) <= 1024, "application-tasks-invalid")
            for owner in application["requesterPassportIds"]:
                passport_id(owner)
            for task in application["accordTaskIds"]:
                digest_id(task)
        from .demand_budgets import validate_sponsorship
        from .evidence_guard import validate_evidence_policy
        validate_sponsorship(self.policy.get("sponsorship"), self.policy["applications"])
        if "evidencePolicy" in self.policy:
            validate_evidence_policy(self.policy["evidencePolicy"])
        reservations = self.policy.get("reservations")
        if reservations is not None:
            exact(reservations, {"format", "windowMs", "maximumQuotes"})
            require(reservations["format"] == "particle-reservation-policy-v1", "reservation-policy-format")
            integer(reservations["windowMs"], 1000, 3600000)
            integer(reservations["maximumQuotes"], 1, 10000)
        owners = set()
        for operator in self.operators:
            exact(operator, {"operatorId", "passportId", "roles", "qualified", "measuredLatencyMs", "capacitySlots"})
            identifier(operator["operatorId"]); passport_id(operator["passportId"])
            require(operator["passportId"] not in owners, "duplicate-admission")
            owners.add(operator["passportId"])
            require(type(operator["roles"]) is list and len(operator["roles"]) > 0 and all(type(role) is str for role in operator["roles"]) and set(operator["roles"]) <= {"requester", "worker", "validator"}, "admission-role-invalid")
            require(type(operator["qualified"]) is bool, "qualification-invalid")
            integer(operator["measuredLatencyMs"], 0, 60000)
            integer(operator["capacitySlots"], 1, 128)
        admitted = {operator["passportId"]: operator for operator in self.operators}
        for application in self.policy["applications"]:
            require(all(owner in admitted and "requester" in admitted[owner]["roles"] for owner in application["requesterPassportIds"]), "requester-operator-admission-required")
        if "issuance" in self.policy:
            # Off unless set: new money for verified public demand, with a fee the payer sees.
            from .issuance import validate_issuance
            validate_issuance(self.policy["issuance"], self.operators,
                              {self.asset["id"], *(item["manifest"]["id"] for item in (self.prs or {}).get("assets", []))})
        if "verification" in self.policy:
            from .verification import validate_verification_policy
            validate_verification_policy(self.policy["verification"], self.operators)

    @property
    def policy_id(self):
        return content_id({"policy": self.policy, "operators": list(self.operators)}, "particle-currency.policy", "particle-currency-policy-v1")

    @property
    def network_pricing_policies(self):
        policies = {self.network_id: self.pricing_policy or {"revision": 1, "fees": []}}
        policies.update({entry["networkId"]: entry["pricingPolicy"] for entry in self.network_policies})
        return policies

    @property
    def network_pricing_controllers(self):
        return {entry["networkId"]: tuple(entry["passportIds"]) for entry in self.pricing_controllers}


def configured_settlement(config, base_directory, key_file=None):
    """Only called by lifespan; disabled mode neither opens a file nor reads a key. The service key comes
    from key_file, or else PARTICLE_SETTLEMENT_KEY_FILE."""
    value = config.get("settlement", {})
    if type(value) is not dict or value.get("enabled") is not True:
        return None
    exact(value, {"enabled", "networkId", "databasePath", "asset", "treasuryPassportId", "genesisAmount", "policy", "operators", "transfersEnabled", "computeEnabled"}, {"prs", "storageLimitBytes", "recoveryReserveBytes", "minFreeBytes", "pricingPolicy", "bridges", "networkPolicies", "pricingControllers"})
    key_file = key_file or os.environ.get("PARTICLE_SETTLEMENT_KEY_FILE")
    require(bool(key_file), "PARTICLE_SETTLEMENT_KEY_FILE-required")
    key = serialization.load_pem_private_key(Path(key_file).read_bytes(), password=None)
    db_path = Path(value["databasePath"])
    if not db_path.is_absolute():
        db_path = Path(base_directory) / db_path
    require(type(value["transfersEnabled"]) is bool and type(value["computeEnabled"]) is bool, "feature-flags-invalid")
    return SettlementConfig(value["networkId"], db_path.resolve(), key, value["asset"], value["treasuryPassportId"], value["genesisAmount"], value["policy"], tuple(value["operators"]), value["transfersEnabled"], value["computeEnabled"], value.get("prs"),
        value.get("storageLimitBytes", 1500000000), value.get("recoveryReserveBytes", 134217728), value.get("minFreeBytes", 20000000000), value.get("pricingPolicy"), tuple(value.get("bridges", ())), tuple(value.get("networkPolicies", ())), tuple(value.get("pricingControllers", ())))


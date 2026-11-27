# SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha
"""Explicit PRS-1 deployment policy. No supply, prices or qualifications are invented."""
from .contracts import exact, identifier, passport_id, digest_id, integer, units, require, content_id

from .resource_work import (PHYSICS_SHARING_KIND, PHYSICS_SHARING_RUNTIME_DIGEST, REALM_HOST_KIND, REALM_HOST_MAXIMUM_TICKS,
                            REALM_HOST_MAXIMUM_TRAVELERS, REALM_HOST_RUNTIME_DIGEST)

KINDS = {"PHY": {"blast-scalar-v1", PHYSICS_SHARING_KIND, REALM_HOST_KIND}, "CMP": {"cmp-chunk-sha256-v1"},
         "NET": {"net-verified-chunk-v1"}, "STO": {"sto-retained-chunk-v1", "sto-merkle-lease-v1"}}
DIMENSIONS = ("memoryBytes", "networkBytes", "storageBytes")


def asset_manifest(value):
    exact(value, {"format", "id", "displayName", "symbol", "decimals"})
    require(value["format"] == "particle-currency-asset-v1", "asset-format-invalid")
    identifier(value["id"]); identifier(value["symbol"])
    require(type(value["displayName"]) is str and 1 <= len(value["displayName"]) <= 128, "asset-name-invalid")
    integer(value["decimals"], 0, 18)
    return value


def validate_prs(value, native, operators):
    if value is None:
        return
    exact(value, {"format", "version", "resourcesEnabled", "exchangeEnabled", "assets", "classes", "exchange", "offerTtlMs", "priceEpochMs", "maximumPriceChangeBps", "maximumOffers"}, {"acceptance", "trust"})
    if "trust" in value:
        # Operator-wide worker history: probation for newcomers, suspension after strikes.
        trust = exact(value["trust"], {"probationJobs", "probationMaximumWorkerAmount", "probationConcurrentJobs", "suspensionMs"}, {"heldBackBps", "heldBackMs"})
        # Storage hosts can have part of their pay held back, forfeited only on a proven failure.
        require(("heldBackBps" in trust) == ("heldBackMs" in trust), "trust-held-back-incomplete")
        if "heldBackBps" in trust:
            integer(trust["heldBackBps"], 1, 5000); integer(trust["heldBackMs"], 1000, 30 * 86400000)
        integer(trust["probationJobs"], 0, 1000)
        units(trust["probationMaximumWorkerAmount"])
        integer(trust["probationConcurrentJobs"], 1, 128)
        integer(trust["suspensionMs"], 0, 30 * 86400000)
    if "acceptance" in value:
        # Workers accept funded work before starting; silence refunds the requester.
        integer(exact(value["acceptance"], {"acceptTtlMs"})["acceptTtlMs"], 1000, 300000)
    require(value["format"] == "particle-resource-policy-v1", "resource-policy-format")
    # A lease host names its mesh peer when it accepts, so lease classes need acceptance.
    require("acceptance" in value or not any(type(item) is dict and item.get("workloadKind") == "sto-merkle-lease-v1" for item in value.get("classes", [])),
            "storage-lease-acceptance-required")
    identifier(value["version"])
    require(type(value["resourcesEnabled"]) is bool and type(value["exchangeEnabled"]) is bool, "resource-flags-invalid")
    integer(value["offerTtlMs"], 1000, 86400000); integer(value["priceEpochMs"], 1000, 86400000)
    integer(value["maximumPriceChangeBps"], 0, 10000); integer(value["maximumOffers"], 1, 1024)
    exchange = exact(value["exchange"], {"quoteTtlMs", "maximumOfferMs", "maximumOpenOffers"})
    integer(exchange["quoteTtlMs"], 1000, 300000); integer(exchange["maximumOfferMs"], 1000, 604800000)
    integer(exchange["maximumOpenOffers"], 1, 1024)
    require(type(value["assets"]) is list and len(value["assets"]) <= 32, "resource-assets-invalid")
    assets, initializations = {native["id"]}, set()
    for record in value["assets"]:
        exact(record, {"manifest", "category", "initializationId", "allocations"})
        manifest = asset_manifest(record["manifest"])
        require(manifest["id"] not in assets and record["category"] in KINDS, "resource-asset-duplicate-or-category")
        assets.add(manifest["id"]); identifier(record["initializationId"])
        require(record["initializationId"] not in initializations, "resource-initialization-duplicate")
        initializations.add(record["initializationId"])
        require(type(record["allocations"]) is list and 1 <= len(record["allocations"]) <= 64, "asset-allocations-invalid")
        owners, total = set(), 0
        for allocation in record["allocations"]:
            exact(allocation, {"passportId", "amount"}); passport_id(allocation["passportId"])
            require(allocation["passportId"] not in owners, "asset-allocation-duplicate")
            owners.add(allocation["passportId"]); total += units(allocation["amount"])
        require(total <= 2**63 - 1, "asset-supply-overflow")
    require(type(value["classes"]) is list and len(value["classes"]) <= 64, "resource-classes-invalid")
    known = {item["passportId"] for item in operators}
    class_ids = set()
    for profile in value["classes"]:
        exact(profile, {"id", "category", "workloadKind", "runtimeManifestDigest", "unit", "maximumUnits", "maximumInputBytes", "maximumLatencyMs", "deadlineMs", "refundDelayMs", "quoteTtlMs", "minimumUnitPrice", "maximumUnitPrice", "assetIds", "requirements", "qualifications"}, {"requiresGpu"})
        require(type(profile.get("requiresGpu", False)) is bool, "resource-gpu-requirement-invalid")
        identifier(profile["id"]); identifier(profile["unit"])
        require(profile["id"] not in class_ids, "resource-class-duplicate"); class_ids.add(profile["id"])
        require(profile["category"] in KINDS and profile["workloadKind"] in KINDS[profile["category"]], "resource-profile-not-supported")
        digest_id(profile["runtimeManifestDigest"]); units(profile["maximumUnits"])
        if profile["workloadKind"] == PHYSICS_SHARING_KIND:
            require(profile["runtimeManifestDigest"] == PHYSICS_SHARING_RUNTIME_DIGEST,
                    "physics-sharing-runtime-not-qualified")
            require(profile["unit"] == "tick" and units(profile["maximumUnits"]) <= 240,
                    "physics-sharing-profile-budget")
        if profile["workloadKind"] == REALM_HOST_KIND:
            require(profile["runtimeManifestDigest"] == REALM_HOST_RUNTIME_DIGEST, "realm-host-runtime-not-qualified")
            require(profile["unit"] == "traveler-tick" and units(profile["maximumUnits"]) <= REALM_HOST_MAXIMUM_TICKS * REALM_HOST_MAXIMUM_TRAVELERS,
                    "realm-host-profile-budget")
        integer(profile["maximumInputBytes"], 1, 98304); integer(profile["maximumLatencyMs"], 1, 60000)
        integer(profile["deadlineMs"], 1000, 86400000); integer(profile["refundDelayMs"], 1000, 86400000)
        integer(profile["quoteTtlMs"], 1000, 300000)
        require(units(profile["minimumUnitPrice"]) <= units(profile["maximumUnitPrice"]), "resource-price-range")
        require(type(profile["assetIds"]) is list and profile["assetIds"] and len(profile["assetIds"]) == len(set(profile["assetIds"])) and set(profile["assetIds"]) <= assets, "resource-price-assets")
        exact(profile["requirements"], set(DIMENSIONS))
        for name in DIMENSIONS:
            integer(profile["requirements"][name], 0, 2**40)
        require(type(profile["qualifications"]) is list and len(profile["qualifications"]) <= 1024, "resource-qualifications-invalid")
        qualified = set()
        for record in profile["qualifications"]:
            exact(record, {"passportId", "evidenceDigest", "expiresAt", "capacity"})
            require(record["passportId"] in known and record["passportId"] not in qualified, "resource-qualification-owner")
            qualified.add(record["passportId"]); digest_id(record["evidenceDigest"]); integer(record["expiresAt"])
            exact(record["capacity"], {"slots", *DIMENSIONS}); integer(record["capacity"]["slots"], 1, 128)
            for name in DIMENSIONS:
                integer(record["capacity"][name], profile["requirements"][name], 2**40)


def prs_policy_id(value):
    return content_id(value, "particle-resource.policy", "particle-resource-policy-v1")

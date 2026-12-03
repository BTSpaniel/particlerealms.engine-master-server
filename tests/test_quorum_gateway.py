# SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha
"""Legacy CometBFT requests remain anchored to operator configuration."""
import asyncio

import pytest

from settlement.contracts import SettlementError
from settlement.quorum_gateway import QuorumGateway


LEDGER_ID = "sha256:256:" + "a" * 64
TRUSTED_HASH = "sha256:256:" + "b" * 64
OTHER_HASH = "sha256:256:" + "c" * 64


class ConfiguredAnchorReached(Exception):
    pass


def gateway():
    value = object.__new__(QuorumGateway)
    value.ledger_id = LEDGER_ID
    value.network_id = "conformance"
    value.trust = {"trustedHeight": 7, "trustedHash": TRUSTED_HASH}

    async def configured_anchor_reached():
        raise ConfiguredAnchorReached

    value.initialize = configured_anchor_reached
    return value


def request():
    return {"body": {"format": "particle-currency-request-v2", "ledgerId": LEDGER_ID,
                     "networkId": "conformance", "action": "wallet.snapshot"}}


@pytest.mark.parametrize(("height", "digest"), [
    ("8", TRUSTED_HASH),
    ("7", OTHER_HASH),
])
def test_legacy_gateway_rejects_caller_selected_trust_anchor(height, digest):
    value = gateway()
    with pytest.raises(SettlementError) as caught:
        asyncio.run(value.handle(request(), "wallet.snapshot", height, digest))
    assert caught.value.code == "quorum-trust-pin-mismatch"
    assert caught.value.status == 409


@pytest.mark.parametrize(("height", "digest"), [
    (None, None),
    ("7", TRUSTED_HASH),
])
def test_legacy_gateway_preserves_configured_anchor_requests(height, digest):
    value = gateway()

    async def scenario():
        value.limit = asyncio.Semaphore(1)
        await value.handle(request(), "wallet.snapshot", height, digest)

    with pytest.raises(ConfiguredAnchorReached):
        asyncio.run(scenario())

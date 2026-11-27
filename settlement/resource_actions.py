# SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha
"""Narrow Passport device purposes for PRS actions."""
SCOPES = {
    "currency.read": {"resources.catalog", "resources.assignments", "resources.status", "resources.runnerPolicy", "resources.fetchStaged",
                      "resources.leaseStatus", "resources.requestRetrieval", "exchange.status", "demand.status", "swap.status", "entity.status", "entity.history"},
    # World Kit entities: the owner's device decides what happens to an entity; a world host's device speaks for its world.
    "entity.own": {"entity.transfer", "entity.lock", "entity.reclaim", "entity.recover", "entity.retire", "entity.hold", "entity.forfeit", "entity.fork"},
    "realm.entity.host": {"entity.register", "entity.anchor", "entity.accept", "entity.reject", "entity.attend"},
    "currency.host": {"resources.heartbeat", "resources.offer", "resources.withdraw", "resources.result", "resources.challenge", "resources.challengeResult",
                      "resources.accept", "resources.decline", "resources.stageChunk", "resources.ackStaged", "resources.leaseTransfer"},
    "currency.deliver": {"resources.delivery"},
    "currency.verify": {"resources.evidence"},
    "currency.compute": {"resources.quote", "resources.settle", "demand.quote", "demand.submit"},
    "currency.spend": {"resources.submit", "resources.cancel", "resources.refund", "exchange.offer", "exchange.quote", "exchange.submit", "exchange.cancel", "demand.createBudget", "demand.closeBudget",
                       "swap.lock", "swap.claim", "swap.refund", "bridge.lock", "bridge.mint", "bridge.reject", "bridge.burn", "bridge.release"},
}


def resource_scope(action):
    return next((scope for scope, actions in SCOPES.items() if action in actions), None)

# SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha
"""Real Ed25519 signatures and deterministic wire vectors, with no test files."""
import copy
import json

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from settlement.contracts import SettlementError, canonical, canonical_request, content_id
from settlement.finality import verify_currency_response as dispatch
from settlement.particle_finality import (FORMAT, PROTOCOL, b64, build_proof, genesis_hash, header_hash,
    merkle_hash, result_bytes, sign_message, validate_block, validate_genesis, validate_trust,
    verify_currency_response, verify_finality, verify_message, verify_votes)


def fixture(*, action="wallet.snapshot", result=None):
    keys = [Ed25519PrivateKey.from_private_bytes(bytes([i]) * 32) for i in range(1, 5)]
    keys.sort(key=lambda key: key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw))
    members = [key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex() for key in keys]
    digest = lambda char: "sha256:256:" + char * 64
    start = 1700000000000
    genesis = {"format": "particle-bft-genesis-v1", "chainId": "particle-conformance", "ledgerId": digest("a"),
               "configurationHash": digest("b"), "initialAppHash": digest("c"), "genesisTimeMs": start, "validators": members}
    anchor = genesis_hash(genesis)
    trust = {"protocol": PROTOCOL, "chainId": genesis["chainId"], "genesisHash": anchor, "genesis": genesis,
             "trustedHeight": 0, "trustedHash": anchor, "trustedAt": start, "trustingPeriodMs": 60000}
    command = {"format": "particle-currency-request-v2", "networkId": "conformance", "ledgerId": genesis["ledgerId"],
               "requestId": "request-conformance-1", "passportId": "prid:v1:user:" + "1" * 64,
               "identityHeadId": digest("2"), "issuedAt": start, "expiresAt": start + 50000,
               "action": action, "payload": {}}
    request = {"body": command}
    body = {"format": "particle-currency-quorum-result-v1", "ledgerId": genesis["ledgerId"],
            "requestId": command["requestId"], "requestDigest": content_id(command, "particle-currency.request", command["format"]),
            "action": command["action"], "result": {"balance": "100"} if result is None else result, "executedAt": start + 1000}
    raw = canonical_request(request).encode()
    execution = {"code": 0, "data": b64(canonical(body).encode())}
    header = {"format": "particle-bft-header-v1", "chainId": genesis["chainId"], "genesisHash": anchor,
              "ledgerId": genesis["ledgerId"], "height": 1, "timeMs": start + 1000, "parentHash": anchor,
              "parentAppHash": genesis["initialAppHash"], "parentResultsHash": "sha256:256:" + merkle_hash([]).hex(),
              "transactionsHash": "sha256:256:" + merkle_hash([raw]).hex(), "transactionCount": 1}
    following = {**header, "height": 2, "timeMs": start + 2000, "parentHash": header_hash(header),
                 "parentAppHash": digest("d"), "parentResultsHash": "sha256:256:" + merkle_hash([result_bytes(execution)]).hex(),
                 "transactionsHash": "sha256:256:" + merkle_hash([]).hex(), "transactionCount": 0}
    def certificate(value):
        return {"round": 0, "votes": [sign_message({"format": "particle-bft-vote-v1", "chainId": genesis["chainId"],
            "genesisHash": anchor, "height": value["height"], "round": 0, "step": "precommit", "blockId": header_hash(value),
            "validator": member}, key) for member, key in zip(members[:3], keys[:3])]}
    block, next_block = {"header": header, "transactions": [b64(raw)]}, {"header": following, "transactions": []}
    proof = build_proof(block, certificate(header), next_block, certificate(following), 0, [execution])
    return {"trust": trust, "request": request, "response": {"body": body, "finality": proof},
            "nowMs": start + 3000, "ledgerId": genesis["ledgerId"], "block": block}


def verify(vector):
    return verify_currency_response(vector["response"], vector["trust"], vector["request"], vector["ledgerId"], vector["nowMs"])


def test_real_native_finality_and_explicit_dispatch():
    vector = fixture()
    verified = verify(vector)
    assert verified["result"] == {"balance": "100"} and verified["checkpoint"]["height"] == 2
    assert dispatch(vector["response"], vector["trust"], vector["request"], vector["ledgerId"], vector["nowMs"]) == verified
    assert validate_block(vector["block"], vector["trust"]["genesis"]) == [canonical_request(vector["request"]).encode()]


@pytest.mark.parametrize("change", [
    lambda v: v["response"]["finality"]["block"]["certificate"]["votes"].pop(),
    lambda v: v["response"]["finality"]["next"]["certificate"]["votes"].__setitem__(2, v["response"]["finality"]["next"]["certificate"]["votes"][0]),
    lambda v: v["response"]["finality"]["block"]["certificate"]["votes"][0].__setitem__("signature", "00" * 64),
    lambda v: v["response"]["body"]["result"].__setitem__("balance", "101"),
    lambda v: v["request"]["body"].__setitem__("requestId", "another-request"),
    lambda v: v["response"]["finality"]["next"]["header"].__setitem__("parentHash", "sha256:256:" + "f" * 64),
    lambda v: v["response"]["finality"]["result"]["aunts"].append("00" * 32),
    lambda v: v["response"]["finality"]["transaction"].__setitem__("index", True),
    lambda v: v.__setitem__("nowMs", v["trust"]["trustedAt"] + v["trust"]["trustingPeriodMs"]),
    lambda v: v["trust"].__setitem__("protocol", "another-engine"),
    lambda v: v["trust"]["genesis"]["validators"].reverse(),
    lambda v: v["trust"].update(trustedHeight=1, trustedHash="sha256:256:" + "e" * 64, trustedAt=v["response"]["body"]["executedAt"]),
    lambda v: v["response"]["finality"]["result"]["execution"].__setitem__("extra", 1),
])
def test_native_proof_mutations_fail_closed(change):
    vector = fixture()
    change(vector)
    with pytest.raises(SettlementError):
        verify(vector)


def test_native_and_legacy_engines_cannot_select_each_others_trust():
    vector = fixture()
    vector["trust"].pop("protocol")
    with pytest.raises(SettlementError):
        dispatch(vector["response"], vector["trust"], vector["request"], vector["ledgerId"], vector["nowMs"])


@pytest.mark.parametrize("count", [1, 2, 3, 7, 31, 32])
def test_all_merkle_positions_and_wrong_roots(count):
    from settlement.particle_finality import _inclusion, merkle_aunts
    values = [str(i).encode() for i in range(count)]
    root = "sha256:256:" + merkle_hash(values).hex()
    for index in range(count):
        proof = {"index": index, "total": count, "aunts": [value.hex() for value in merkle_aunts(values, index)]}
        _inclusion(proof, values[index], root, count)
        with pytest.raises(SettlementError):
            _inclusion(proof, b"changed", root, count)


def test_unknown_fields_in_trust_and_membership_fail_closed():
    vector = fixture()
    vector["trust"]["membershipAuthority"] = "endpoint"
    with pytest.raises(SettlementError):
        validate_trust(vector["trust"])
    genesis = fixture()["trust"]["genesis"]
    genesis["validators"][3] = genesis["validators"][0]
    with pytest.raises(SettlementError):
        validate_genesis(genesis)


def test_report_dispatch_requires_finalized_exact_report_and_original_ledger():
    from settlement.finality import verify_quorum_report
    ledger = fixture()["ledgerId"]
    report = {"format": "particle-supply-report-v2", "ledgerId": ledger, "assets": []}
    vector = fixture(action="wallet.supplyReport", result={"report": {"body": report}})
    envelope = {"body": report, "quorum": {"request": vector["request"], "response": vector["response"]}}
    assert verify_quorum_report(envelope, vector["trust"], ledger, vector["nowMs"])
    changed = copy.deepcopy(envelope)
    changed["body"]["assets"] = [{"supply": "1000000"}]
    assert not verify_quorum_report(changed, vector["trust"], ledger, vector["nowMs"])
    assert not verify_quorum_report(envelope, vector["trust"], "sha256:256:" + "f" * 64, vector["nowMs"])
    wrong = fixture(result={"report": {"body": report}})
    assert not verify_quorum_report({"body": report, "quorum": {"request": wrong["request"],
        "response": wrong["response"]}}, wrong["trust"], ledger, wrong["nowMs"])

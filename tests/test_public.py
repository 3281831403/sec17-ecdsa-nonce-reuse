"""Public acceptance tests for ECDSA nonce hygiene."""

from __future__ import annotations

import pytest

from ecdsanonce import (
    N,
    STAGES,
    compile_params,
    derive_nonce,
    guard_sign,
    profile,
    public_key,
    recover_secret,
    run_signer,
    sign,
    verify,
)

SECRET = 0x0BADC0FFEE1234567890ABCDEF1234567890ABCDEF1234567890ABCDEF123456


def doc(**over):
    raw = {"curve": "secp256k1", "max_signatures": 4, "low_s": True}
    raw.update(over)
    return {"ecdsa": raw}


def params(**over):
    return compile_params(doc(**over))


def empty_state():
    return {"used": {}, "events": []}


def test_nonce_is_bound_to_the_message():
    assert derive_nonce(SECRET, "alpha") != derive_nonce(SECRET, "beta")
    assert 1 <= derive_nonce(SECRET, "alpha") < N
    signature = sign(params(), SECRET, "alpha")
    assert verify(params(), public_key(SECRET), "alpha", signature) is True
    assert verify(params(), public_key(SECRET), "beta", signature) is False
    assert profile()["stages"] == list(STAGES)


def test_signing_the_same_message_twice_is_stable():
    first = guard_sign(params(), SECRET, "alpha", empty_state(), 424242)
    assert first["state"] == "signed"
    second = guard_sign(params(), SECRET, "alpha", {"used": first["register"], "events": first["events"]}, 424242)
    assert second["state"] == "signed" and second["r"] == first["r"]

    run = run_signer(doc(), SECRET, ["alpha", "alpha"])
    assert run["state"] == "audited" and run["count"] == 2


def test_low_s_is_enforced_on_both_sides():
    for message in ("alpha", "beta", "gamma"):
        signature = sign(params(), SECRET, message)
        assert signature["s"] <= N // 2
    signature = sign(params(), SECRET, "alpha")
    high = {"r": signature["r"], "s": N - signature["s"]}
    assert verify(params(), public_key(SECRET), "alpha", high) is False


def test_reusing_a_nonce_across_messages_is_refused():
    first = guard_sign(params(), SECRET, "alpha", empty_state(), 777)
    assert first["state"] == "signed"
    second = guard_sign(params(), SECRET, "beta", {"used": first["register"], "events": first["events"]}, 777)
    assert second["state"] == "skipped" and second["reason"] == "nonce_reuse"
    assert second["stages"] == list(STAGES[:5])


def test_signature_limit_and_recovery_agree():
    run = run_signer(doc(max_signatures=2), SECRET, ["alpha", "beta", "gamma"])
    assert run["state"] == "skipped" and run["reason"] == "limit"

    one = sign(params(), SECRET, "alpha", 555)
    two = sign(params(), SECRET, "beta", 555)
    recovered = recover_secret(params(), {"message": "alpha", "r": one["r"], "s": one["s"]},
                               {"message": "beta", "r": two["r"], "s": two["s"]})
    assert recovered == SECRET
    assert public_key(recovered) == public_key(SECRET)

    ordered = run_signer(doc(), SECRET, ["alpha", "beta", "gamma"])
    assert ordered["state"] == "audited" and ordered["count"] == 3
    assert [event["message"] for event in ordered["events"]] == [
        hex(int(__import__("hashlib").sha256(item.encode()).hexdigest(), 16) % N) for item in ("alpha", "beta", "gamma")
    ]
    with pytest.raises(ValueError):
        compile_params(doc(max_signatures=7))
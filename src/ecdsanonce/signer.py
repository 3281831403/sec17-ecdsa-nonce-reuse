"""ECDSA signing service over secp256k1 with nonce hygiene.

Stages run in order: parameter compile, nonce derivation, signature build,
signature verify, reuse guard, audit.  The nonce is bound to the message, every
signature is re-verified before it is released, and a nonce that already signed
a different message is refused so that two signatures can never share an r.
"""

from __future__ import annotations

import hashlib
import hmac
import re

ERROR = "invalid ecdsa signature"
P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
G = (GX, GY)
HALF = N // 2
STAGES = ("params", "nonce", "sign", "verify", "guard", "audit")
CURVES = ("secp256k1",)
MAX_SIGNATURES = 6
MESSAGE = re.compile(r"^[\x20-\x7e]{1,64}$")


def _fail():
    raise ValueError(ERROR)


def _text(value, limit, low=1):
    if not isinstance(value, str) or not value.isascii():
        _fail()
    if not low <= len(value) <= limit:
        _fail()
    return value


def _int(value, low, high):
    if isinstance(value, bool) or not isinstance(value, int):
        _fail()
    if not low <= value <= high:
        _fail()
    return value


def _exact(value, keys):
    if not isinstance(value, dict) or set(value) != set(keys):
        _fail()
    return value


def _skip(stage, reason):
    return {
        "state": "skipped",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "signed": False,
        "reason": reason,
    }


def _rejected(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "signed": False,
        "reason": reason,
    }


def profile():
    """Report stage order, the curve and the signing envelopes."""
    return {
        "stages": list(STAGES),
        "curves": list(CURVES),
        "order": hex(N),
        "signatures": [1, MAX_SIGNATURES],
        "low_s": True,
    }


def _add(left, right):
    if left is None:
        return right
    if right is None:
        return left
    if left[0] == right[0] and (left[1] + right[1]) % P == 0:
        return None
    if left == right:
        slope = (3 * left[0] * left[0]) * pow(2 * left[1], -1, P) % P
    else:
        slope = (right[1] - left[1]) * pow(right[0] - left[0], -1, P) % P
    x = (slope * slope - left[0] - right[0]) % P
    y = (slope * (left[0] - x) - left[1]) % P
    return (x, y)


def _mul(scalar, point):
    result = None
    addend = point
    while scalar:
        if scalar & 1:
            result = _add(result, addend)
        addend = _add(addend, addend)
        scalar >>= 1
    return result


def _on_curve(point):
    if not isinstance(point, (tuple, list)) or len(point) != 2:
        return False
    x, y = point
    if isinstance(x, bool) or isinstance(y, bool) or not isinstance(x, int) or not isinstance(y, int):
        return False
    if not (0 <= x < P and 0 <= y < P):
        return False
    return (y * y - x * x * x - 7) % P == 0


def compile_params(document):
    """Compile the signing profile document."""
    if not isinstance(document, dict) or set(document) != {"ecdsa"}:
        _fail()
    raw = _exact(document["ecdsa"], ("curve", "max_signatures", "low_s"))
    if raw["curve"] not in CURVES:
        _fail()
    limit = _int(raw["max_signatures"], 1, MAX_SIGNATURES)
    if not isinstance(raw["low_s"], bool):
        _fail()
    return {
        "state": "parsed",
        "stage": "params",
        "stages": list(STAGES[:1]),
        "curve": raw["curve"],
        "max_signatures": limit,
        "low_s": raw["low_s"],
    }


def _digest(message):
    return int(hashlib.sha256(message.encode("ascii")).hexdigest(), 16) % N


def derive_nonce(secret, message):
    """Derive the per-message nonce from the key and the message bytes."""
    _int(secret, 1, N - 1)
    text = _text(message, 64)
    if MESSAGE.match(text) is None:
        _fail()
    seed = secret.to_bytes(32, "big")
    material = hmac.new(seed, b"ecdsa-nonce|" + text.encode("ascii"), hashlib.sha256).digest()
    return 1 + int.from_bytes(material, "big") % (N - 1)


def public_key(secret):
    """Return the affine public point for a private scalar."""
    _int(secret, 1, N - 1)
    point = _mul(secret, G)
    if point is None:
        _fail()
    return point


def sign(params, secret, message, k=None):
    """Build a signature, normalising s to the lower half when configured."""
    if params.get("state") != "parsed":
        return params
    _int(secret, 1, N - 1)
    text = _text(message, 64)
    if MESSAGE.match(text) is None:
        _fail()
    nonce = derive_nonce(secret, text) if k is None else _int(k, 1, N)
    if not 1 <= nonce < N:
        _fail()
    point = _mul(nonce, G)
    if point is None:
        _fail()
    r = point[0] % N
    if r == 0:
        _fail()
    z = _digest(text)
    s = (pow(nonce, -1, N) * (z + r * secret)) % N
    if s == 0:
        _fail()
    if s > HALF:
        s = N - s
    return {"r": r, "s": s}


def verify(params, public, message, signature):
    """Verify a signature with range checks and low-s enforcement."""
    if params.get("state") != "parsed":
        return False
    text = _text(message, 64)
    if MESSAGE.match(text) is None:
        _fail()
    if not _on_curve(public):
        _fail()
    item = _exact(signature, ("r", "s"))
    r = item["r"]
    s = item["s"]
    if isinstance(r, bool) or isinstance(s, bool) or not isinstance(r, int) or not isinstance(s, int):
        _fail()
    if not (1 <= r < N and 1 <= s < N):
        return False
    if params.get("low_s", True) and s > HALF:
        return False
    z = _digest(text)
    inverse = pow(s, -1, N)
    u1 = z * inverse % N
    u2 = r * inverse % N
    point = _add(_mul(u1, G), _mul(u2, public))
    if point is None:
        return False
    return point[0] % N == r


def guard_sign(params, secret, message, state, k=None):
    """Sign one message, refusing an r that already signed another message."""
    if params.get("state") != "parsed":
        return params
    text = _text(message, 64)
    if MESSAGE.match(text) is None:
        _fail()
    if not isinstance(state, dict) or set(state) != {"used", "events"}:
        _fail()
    signature = sign(params, secret, text, k)
    if signature["r"] == 0:
        return _skip("sign", "zero_r")
    mark = _digest(text)
    if not verify(params, public_key(secret), text, signature):
        return _skip("verify", "signature")
    used = dict(state["used"])
    events = list(state["events"])
    if len(events) >= params["max_signatures"]:
        return _skip("guard", "limit")
    key = format(signature["r"], "064x")
    if key in used and used[key] != mark:
        return _skip("guard", "nonce_reuse")
    used[key] = mark
    events.append({"r": key, "message": hex(mark)})
    return {
        "state": "signed",
        "stage": "guard",
        "stages": list(STAGES[:5]),
        "signed": True,
        "r": signature["r"],
        "s": signature["s"],
        "register": used,
        "events": events,
        "public": public_key(secret),
    }


def recover_secret(params, first, second):
    """Recover the private scalar from two signatures that share an r."""
    if params.get("state") != "parsed":
        return params
    left = _exact(first, ("message", "r", "s"))
    right = _exact(second, ("message", "r", "s"))
    one = _text(left["message"], 64)
    two = _text(right["message"], 64)
    if one == two:
        _fail()
    if left["r"] != right["r"] or left["s"] == right["s"]:
        _fail()
    for item in (left, right):
        if isinstance(item["s"], bool) or not isinstance(item["s"], int) or not (1 <= item["s"] < N):
            _fail()
    r = left["r"]
    if isinstance(r, bool) or not isinstance(r, int) or not (1 <= r < N):
        _fail()
    z1 = _digest(one)
    z2 = _digest(two)
    for epsilon in ((1, 1), (1, -1), (-1, 1), (-1, -1)):
        s1 = epsilon[0] * left["s"] % N
        s2 = epsilon[1] * right["s"] % N
        if (s1 - s2) % N == 0:
            continue
        nonce = (z1 - z2) * pow((s1 - s2) % N, -1, N) % N
        if nonce == 0:
            continue
        point = _mul(nonce, G)
        if point is None or point[0] % N != r:
            continue
        secret = (s1 * nonce - z1) * pow(r, -1, N) % N
        if not 1 <= secret < N:
            continue
        return secret
    _fail()


def _validate(params, secret):
    """Validate the compiled params document and the private scalar."""
    if params.get("state") != "parsed":
        _fail()
    _int(secret, 1, N - 1)
    curve = params.get("curve")
    limit = params.get("max_signatures")
    if curve not in CURVES:
        _fail()
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= MAX_SIGNATURES:
        _fail()
    if not isinstance(params.get("low_s"), bool):
        _fail()


def run_signer(document, secret, messages):
    """Drive params, nonce, sign, verify, guard and audit for each message."""
    try:
        params = compile_params(document)
        _validate(params, secret)
        batch = list(messages)
        if not batch:
            _fail()
    except (ValueError, TypeError):
        return _rejected("params", "malformed_params")
    state = {"used": {}, "events": []}
    for message in batch:
        try:
            result = guard_sign(params, secret, message, state)
        except (ValueError, TypeError, KeyError):
            return _rejected("nonce", "malformed_message")
        if result["state"] != "signed":
            return result
        state = {"used": dict(result["register"]), "events": list(result["events"])}
    try:
        return _audit(params, state)
    except (ValueError, TypeError, KeyError):
        return _rejected("audit", "malformed_state")


def _audit(params, state):
    """Report the signed messages in the order in which they were accepted."""
    if params.get("state") != "parsed":
        return params
    if not isinstance(state, dict) or set(state) != {"used", "events"}:
        _fail()
    events = list(state["events"])
    return {
        "state": "audited",
        "stage": "audit",
        "stages": list(STAGES),
        "signed": True,
        "count": len(events),
        "events": [dict(event) for event in events],
        "fingerprint": "ecdsa_" + hashlib.sha256(
            "|".join(event["r"] for event in events).encode("ascii")
        ).hexdigest()[:20],
    }
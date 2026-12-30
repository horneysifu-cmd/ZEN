"""Encrypted SIFU Dashboard license-only transport; never accepts unsealed responses."""
import base64
import json
import os

from urllib.request import Request, build_opener, HTTPRedirectHandler
from urllib.error import HTTPError
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

PUBLIC_KEY = b"""-----BEGIN PUBLIC KEY-----
MIIBojANBgkqhkiG9w0BAQEFAAOCAY8AMIIBigKCAYEAxlrJlumsl4d6/IFCVgE5
1nokEgeMu5ZFV3CxBOC6P8BxBzzh346UiGE1cydy4aOHIOFHk3r778vcN4Vtl0i8
qy7DmXP+RKU4sWy1P12crGyL7SfKo1+6oBFpeTMTimDKF5Hh72/fGL0Mwj9LLQgX
+hXgIaNyM/R5w2BoTBm0ogujhlciTtI/O6uhM7JDIrMwd6XTSNCHnZjgm5WXGkQJ
mjARqqpcazEecjMie9USPM5ICyLOmV3sFihBGEe+F2NrW8irC5e6z5O6aRotOmL+
lslzZKWE+fVY3vZ8i4BcXyLZeidnfXCuZrRalombepTUUOkg8qnVcW0B8B3JXfGd
CXUv/WFps/gHHMM4htbxxYOoxmhr5betbgQwcMa7oY1Ck384rwmw0oqLx3NHLUPS
RxPdldvofuwbLt7gjVPuSQTB5udeokwpJNtbFtEYhgdWVoX19MviNLxEjd9DH67e
jwqLIGXsVD+t8P3Xfdbhe/Z3rrens7ATZFxWSunohVf3AgMBAAE=
-----END PUBLIC KEY-----"""
ORIGIN = "https://dashboard.160-236-59-174.sslip.io"
ALLOWED = frozenset(("activation/start", "activation/status", "session/challenge",
                     "session/validate", "session/refresh", "session/lease"))
OAEP = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
PSS = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32)


def b64(data):
    return base64.b64encode(data).decode("ascii")


def unb64(value):
    return base64.b64decode(value, validate=True)


def load_key(pem=PUBLIC_KEY):
    key = serialization.load_pem_public_key(pem)
    if not isinstance(key, rsa.RSAPublicKey) or key.key_size != 3072:
        raise ValueError("Expected RSA-3072 public key")
    return key


def seal(payload, key):
    aes = AESGCM.generate_key(bit_length=256)
    nonce = os.urandom(12)
    packed = AESGCM(aes).encrypt(nonce, json.dumps(payload, separators=(",", ":")).encode(), None)
    return {"v": 1, "k": b64(key.encrypt(aes, OAEP)), "n": b64(nonce), "p": b64(packed)}, aes


def open_response(envelope, aes, key):
    if not isinstance(envelope, dict) or envelope.get("v") != 1:
        raise ValueError("Unsealed dashboard response")
    nonce, packed, sig = (unb64(envelope[k]) for k in ("n", "p", "s"))
    if len(nonce) != 12 or not 17 <= len(packed) <= 2_000_000 or len(sig) != 384:
        raise ValueError("Invalid dashboard envelope")
    key.verify(sig, b"\x01" + nonce + packed, PSS, hashes.SHA256())
    payload = json.loads(AESGCM(aes).decrypt(nonce, packed, None))
    if not isinstance(payload, dict):
        raise ValueError("Invalid dashboard response")
    return payload


def request_license(path, payload, *, access_token=None, proof_headers=None):
    if path not in ALLOWED:
        raise ValueError("Not a license API")
    key = load_key()
    envelope, aes = seal(payload, key)
    headers = {"x-vita-product": "robo", "Accept": "application/json"}
    if access_token:
        headers["Authorization"] = "Bearer " + access_token
    for name in ("x-tola-installation-id", "x-tola-timestamp", "x-tola-nonce", "x-tola-proof"):
        if proof_headers and name in proof_headers:
            headers[name] = proof_headers[name]
    class NoRedirect(HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, hdrs, newurl):
            return None

    headers["Content-Type"] = "application/json"
    req = Request(ORIGIN + "/api/v1/" + path, data=json.dumps(envelope).encode(),
                  headers=headers, method="POST")
    try:
        response = build_opener(NoRedirect()).open(req, timeout=10)
    except HTTPError as error:
        response = error
    with response:
        if 300 <= response.status < 400:
            raise ValueError("Unexpected dashboard redirect")
        body = response.read(3_000_001)
        if len(body) > 3_000_000:
            raise ValueError("Dashboard response too large")
        return response.status, open_response(json.loads(body), aes, key)

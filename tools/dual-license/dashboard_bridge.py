"""License-only gateway. Device private keys remain on the iOS device."""
import base64
import datetime
import hashlib
import secrets
import threading
import time
import uuid
from cryptography.hazmat.primitives.asymmetric import ec
from dashboard_transport import request_license

lock = threading.RLock()
pending = {}
authorized = {}
MAX_PENDING = 512
MAX_SESSIONS = 4096


def _invalid(reason="Invalid Key"):
    return {"valid": False, "reason": reason}


def _bounded(value, limit):
    if not isinstance(value, str) or not 1 <= len(value) <= limit:
        raise ValueError("Invalid field")
    return value


def _uuid(value):
    return str(uuid.UUID(_bounded(value, 64)))


def _prune(now):
    for records in (pending, authorized):
        for k in list(records):
            if records[k]["deadline"] <= now:
                records.pop(k, None)


def _token_id(token):
    return hashlib.sha256(token.encode()).hexdigest()


def _epoch(value):
    date = datetime.datetime.fromisoformat(value.replace("Z", "+00:00"))
    if date.tzinfo is None:
        raise ValueError("Missing timezone")
    return int(date.timestamp())


def login(data, key, device, mint_session):
    if not isinstance(data, dict) or data.get("dashboard_protocol") != 1:
        return _invalid("Invalid Key or Key Deleted")
    try:
        key = _bounded(key, 512)
        device = _bounded(device, 128)
        hwid = _uuid(device)
        now = time.time()
        if data.get("dashboard_continuation"):
            continuation = _bounded(data["dashboard_continuation"], 128)
            signature = _bounded(data.get("dashboard_signature"), 256)
            with lock:
                _prune(now)
                record = pending.get(continuation)
                if not record or record["key"] != key or record["device"] != device:
                    return _invalid("Activation challenge expired")
                pending.pop(continuation)
            status, result = request_license("activation/status", {
                "activation_id": record["activation_id"], "poll_token": record["poll_token"],
                "challenge_id": record["challenge_id"], "installation_id": record["installation"],
                "proof_signature": signature,
                "proof_signature_format": "ecdsa-p256-sha256-der-base64",
            })
            if status != 200 or result.get("status") != "active":
                return _invalid("Dashboard activation denied")
            cred = result["credentials"]
            profile = cred["profile"]
            if _uuid(profile["udid"]) != hwid:
                return _invalid("Dashboard device mismatch")
            expires = _epoch(profile["expires_at"])
            deadline = min(expires, _epoch(cred["access_expires_at"]))
            if deadline <= time.time():
                return _invalid("Dashboard session expired")
            token = _bounded(cred["access_token"], 8192)
            bot_token, enc_key = mint_session(key, device, deadline)
            with lock:
                _prune(time.time())
                if len(authorized) >= MAX_SESSIONS:
                    return _invalid("License service busy; retry")
                authorized[_token_id(bot_token)] = {
                    "key":key, "device":device, "token":token,
                    "installation":record["installation"], "deadline":deadline,
                }
            return {"status":"success","valid":True,"key_type":"premium",
                    "key_brand":"zex","license_source":"dashboard",
                    "message":"Access Granted!", "expires":expires,
                    "expires_at":profile["expires_at"], "created_at":"N/A",
                    "session_token":bot_token, "enc_key":enc_key}

        installation = _uuid(data.get("dashboard_installation"))
        pub = _bounded(data.get("dashboard_public_key"), 256)
        point = base64.b64decode(pub, validate=True)
        if len(point) != 65 or point[0] != 4:
            return _invalid("Invalid device public key")
        ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), point)
        with lock:
            _prune(now)
            if len(pending) >= MAX_PENDING:
                return _invalid("License service busy; retry")
        status, result = request_license("activation/start", {
            "license_key":key,"device_hwid":hwid,"installation_id":installation,
            "public_key":pub,"public_key_format":"p256-x963-base64",
            "device_model":_bounded(data.get("model"), 64),
            "system_version":_bounded(data.get("ios"), 64),
            "system_build":_bounded(data.get("system_build"), 64),
            "app_version":_bounded(data.get("app_version"), 64),
            "app_build":_bounded(data.get("app_build"), 64),
        })
        if status != 200:
            if result.get("error") in ("Invalid License", "This key does not work on this app"):
                return _invalid("Invalid Key")
            return _invalid("Dashboard license denied")
        continuation = secrets.token_urlsafe(32)
        challenge = _bounded(result["challenge"], 512)
        with lock:
            _prune(time.time())
            if len(pending) >= MAX_PENDING:
                return _invalid("License service busy; retry")
            pending[continuation] = {
                "key":key,"device":device,"installation":installation,
                "activation_id":result["activation_id"],"poll_token":result["poll_token"],
                "challenge_id":result["challenge_id"],"deadline":time.time()+120,
            }
        return {"valid":False,"dashboard_challenge":challenge,
                "dashboard_continuation":continuation}
    except Exception:
        return _invalid("Dashboard license service unavailable; retry")


def authorize(key, device, session, headers):
    try:
        with lock:
            _prune(time.time())
            record = authorized.get(_token_id(session))
            if not record or record["key"] != key or record["device"] != device:
                return False
            record = dict(record)
        proof = {name: headers.get(name, "") for name in
                 ("x-tola-installation-id","x-tola-timestamp","x-tola-nonce","x-tola-proof")}
        if proof["x-tola-installation-id"] != record["installation"] or not all(proof.values()):
            return False
        if any(len(value)>512 for value in proof.values()):
            return False
        code, result = request_license("session/lease", {}, access_token=record["token"], proof_headers=proof)
        return code == 200 and isinstance(result.get("lease"), str) and bool(result["lease"])
    except Exception:
        return False

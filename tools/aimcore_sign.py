#!/usr/bin/env python3
"""Sign the main arm64 app with an authorized matching provisioning profile."""
import argparse
import getpass
import os
import plistlib
import re
import shutil
import stat
import struct
import subprocess
import tempfile
import zipfile
from datetime import datetime, timezone
from pathlib import Path

BUNDLE_RE = re.compile(r"[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+")
MAX_EXPANDED = 700 * 1024 * 1024


def invoke(args, password=None, cwd=None):
    data = None if password is None else (password + "\n").encode()
    result = subprocess.run(args, input=data, cwd=cwd, capture_output=True, timeout=240)
    if result.returncode:
        raise ValueError(f"{Path(args[0]).name} failed during {args[1] if len(args)>1 else 'signing'}")
    return result.stdout


def app_info(path, check_signature=False):
    with zipfile.ZipFile(path) as z:
        entries = z.infolist()
        seen = set()
        if len(entries) > 30000 or sum(i.file_size for i in entries) > MAX_EXPANDED:
            raise ValueError("IPA exceeds inspection limits")
        for i in entries:
            name = i.filename
            if name.startswith("/") or "\\" in name or ".." in name.split("/") or name in seen or i.flag_bits & 1 or stat.S_ISLNK(i.external_attr >> 16):
                raise ValueError("Unsafe archive entry")
            seen.add(name)
            if re.search(r"\.appex/Info\.plist$|/Watch/[^/]+\.app/Info\.plist$", name):
                raise ValueError("Extensions require separate provisioning profiles")
        matches = [i for i in entries if re.fullmatch(r"Payload/[^/]+\.app/Info\.plist", i.filename)]
        if len(matches) != 1 or matches[0].file_size > 1024 * 1024:
            raise ValueError("Expected one main app Info.plist")
        item = matches[0]
        info = plistlib.loads(z.read(item))
        bundle = info.get("CFBundleIdentifier")
        if not isinstance(bundle, str) or not BUNDLE_RE.fullmatch(bundle):
            raise ValueError("Invalid app Bundle ID")
        if not check_signature:
            return bundle
        executable = info.get("CFBundleExecutable", "")
        if not isinstance(executable, str) or not executable or "/" in executable or executable in (".", ".."):
            raise ValueError("Invalid application executable")
        data = z.read(item.filename.rsplit("/", 1)[0] + "/" + executable)
        return bundle, signature_entitlements(data)


def signature_entitlements(data):
    # Current AIM CORE PRO workflow produces a thin little-endian arm64 Mach-O.
    if len(data) < 32 or data[:4] != b"\xcf\xfa\xed\xfe":
        raise ValueError("Expected thin 64-bit Mach-O for signature validation")
    count, size = struct.unpack_from("<II", data, 16)
    if count > 65536 or size > len(data) - 32:
        raise ValueError("Invalid Mach-O header")
    p = 32
    sig = None
    for _ in range(count):
        if p + 8 > 32 + size:
            raise ValueError("Truncated Mach-O command")
        cmd, length = struct.unpack_from("<II", data, p)
        if length < 8 or p + length > 32 + size:
            raise ValueError("Invalid Mach-O command size")
        if cmd == 0x1d:
            if length < 16 or sig is not None:
                raise ValueError("Invalid code signature command")
            start, length_sig = struct.unpack_from("<II", data, p+8)
            if start + length_sig > len(data):
                raise ValueError("Code signature outside executable")
            sig = data[start:start+length_sig]
        p += length
    if sig is None or len(sig) < 12:
        raise ValueError("No embedded code signature")
    magic, length, count = struct.unpack_from(">III", sig)
    if magic != 0xfade0cc0 or length > len(sig) or count > (length-12)//8:
        raise ValueError("Invalid code signature superblob")
    for i in range(count):
        kind, off = struct.unpack_from(">II", sig, 12+i*8)
        if kind != 5:
            continue
        if off+8 > length:
            raise ValueError("Invalid entitlement offset")
        tag, n = struct.unpack_from(">II", sig, off)
        if tag != 0xfade7171 or n < 8 or off+n > length:
            raise ValueError("Invalid XML entitlement blob")
        return plistlib.loads(sig[off+8:off+n])
    raise ValueError("No embedded XML signing entitlements to verify")


def matching_bundle(original, application_id):
    if not isinstance(application_id, str) or "." not in application_id:
        raise ValueError("Provisioning profile has no application-identifier")
    team, permitted = application_id.split(".", 1)
    if not re.fullmatch(r"[A-Za-z0-9]+", team):
        raise ValueError("Invalid application identifier prefix")
    if permitted.endswith("*"):
        if "*" in permitted[:-1] or not original.startswith(permitted[:-1]):
            raise ValueError("Original bundle is not covered by wildcard provisioning")
        return original, team+"."+original
    if not BUNDLE_RE.fullmatch(permitted):
        raise ValueError("Invalid explicit profile Bundle ID")
    return permitted, team+"."+permitted


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ipa", required=True, type=Path)
    parser.add_argument("--p12", required=True, type=Path)
    parser.add_argument("--profile", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    ipa, p12, profile, output = (p.resolve() for p in (args.ipa, args.p12, args.profile, args.output))
    if output.exists() or output in (ipa, p12, profile):
        raise ValueError("Output must be a new file")
    original = app_info(ipa)
    # CMS integrity is checked; this is not Apple certificate-chain/OCSP validation.
    prov = plistlib.loads(invoke(["openssl", "cms", "-verify", "-inform", "DER", "-in", str(profile), "-noverify"]))
    expires = prov.get("ExpirationDate")
    if not isinstance(expires, datetime):
        raise ValueError("Provisioning profile missing expiry")
    if expires.tzinfo is None:
        expires = expires.replace(tzinfo=timezone.utc)
    if expires <= datetime.now(timezone.utc):
        raise ValueError("Provisioning profile expired")
    new_id, expected_id = matching_bundle(original, prov.get("Entitlements", {}).get("application-identifier"))
    print("Original Bundle ID:", original)
    print("Provisioning-matched Bundle ID:", new_id)
    password = getpass.getpass("P12 password (hidden): ")
    if "\n" in password or "\r" in password:
        raise ValueError("Unsupported password format")
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="aimcore-sign-") as folder:
        work = Path(folder)
        key, cert, signed = work/"key.pem", work/"cert.pem", work/"signed.ipa"
        invoke(["openssl", "pkcs12", "-in", str(p12), "-passin", "stdin", "-nocerts", "-nodes", "-out", str(key)], password)
        invoke(["openssl", "pkcs12", "-in", str(p12), "-passin", "stdin", "-clcerts", "-nokeys", "-out", str(cert)], password)
        der = invoke(["openssl", "x509", "-in", str(cert), "-outform", "DER"])
        if der not in prov.get("DeveloperCertificates", []):
            raise ValueError("Certificate is not authorized by provisioning profile")
        invoke(["openssl", "x509", "-in", str(cert), "-checkend", "0", "-noout"])
        invoke(["zsign", "-k", str(key), "-c", str(cert), "-m", str(profile), "-b", new_id, "-o", str(signed), str(ipa)], cwd=folder)
        actual, entitlements = app_info(signed, True)
        if actual != new_id or entitlements.get("application-identifier") != expected_id:
            raise ValueError("Final IPA Bundle ID and signed application identifier did not match")
        output.parent.mkdir(parents=True, exist_ok=True)
        with output.open("xb") as out, signed.open("rb") as inp:
            shutil.copyfileobj(inp, out)
        print("Verified matching signed IPA:", output)
        print("Bundle ID:", actual)
        print("Application identifier:", expected_id)


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, subprocess.SubprocessError, zipfile.BadZipFile) as exc:
        raise SystemExit(str(exc))

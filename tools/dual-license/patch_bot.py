"""Install gateway hooks only if known source anchors match; no service changes."""
import ast
from pathlib import Path
from datetime import datetime
import os
import shutil
import sys

p = Path(sys.argv[1] if len(sys.argv)>1 else "server.py")
s = p.read_text()
if "import dashboard_bridge as _dashboard_bridge" in s:
    raise SystemExit("Already installed")
def replace(old,new):
    global s
    if s.count(old) != 1:
        raise SystemExit("Source mismatch, nothing changed")
    s = s.replace(old,new,1)

replace("def _make_app_session(key, hwid, exp_ts=None):",
        "import dashboard_bridge as _dashboard_bridge\n\ndef _make_app_session(key, hwid, exp_ts=None):")
replace('    if key not in kd:\n        return jsonify({"valid": False, "reason": "Invalid Key or Key Deleted"})',
        '    if key not in kd:\n        return jsonify(_dashboard_bridge.login(data, key, device, _make_app_session))')
replace('    if not kd or kd.get("banned"):\n        return False, "", "Invalid or banned key"\n    if kd.get("device") and kd["device"] != hwid:\n        return False, "", "Device mismatch"\n    exp = kd.get("expires", 0)\n    if exp > 0 and int(_time.time()) > exp:\n        return False, "", "Key expired"',
        '    if kd is not None:\n        if kd.get("banned"):\n            return False, "", "Invalid or banned key"\n        if kd.get("device") and kd["device"] != hwid:\n            return False, "", "Device mismatch"\n        exp = kd.get("expires", 0)\n        if exp > 0 and int(_time.time()) > exp:\n            return False, "", "Key expired"')
replace('    if not hmac.compare_digest(sig.lower(), expected.lower()):\n        return False, "", "Bad signature"\n    return True, enc_key, key',
        '    if not hmac.compare_digest(sig.lower(), expected.lower()):\n        return False, "", "Bad signature"\n    if kd is None and not _dashboard_bridge.authorize(key, hwid, tok, req.headers):\n        return False, "", "Invalid or expired dashboard session"\n    return True, enc_key, key')
compile(s,str(p),"exec")
backup=p.with_name(p.name+".dual-license-"+datetime.now().strftime("%Y%m%d-%H%M%S")+".bak")
shutil.copy2(p,backup)
backup.chmod(0o600)
tmp=p.with_name(p.name+".dual-license.tmp")
tmp.write_text(s)
st=p.stat()
os.chown(tmp,st.st_uid,st.st_gid)
tmp.chmod(0o600)
os.replace(tmp,p)
print("Patch installed; backup:",backup)

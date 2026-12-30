# Dual-license integration (draft)

The existing bot key database remains the first authority. Only a key absent from that database is offered the ROBO Dashboard activation protocol. A locally banned, expired, or device-locked key cannot fall back.

The iOS client generates a P-256 private key in Keychain and signs the Dashboard challenge. The bot encodes and verifies the Dashboard RSA-3072/AES-GCM envelopes, retains only the active Dashboard access token in memory, and mints a normal bot session. Protected bot requests must have both the existing bot HMAC and a fresh device signature accepted by the Dashboard lease route. The Dashboard does not send any notices, updates, or other app settings. The bridge does not copy or create keys in the bot database. Dashboard credentials expire within the original Dashboard limits and are lost on bot restart. Reopening the app reactivates them; foreground app renewals are attempted after 40 minutes.

## Server deployment

Requires Python cryptography and the same existing bot virtual environment. The patch checks exact known source anchors and stops on mismatch. Test against a staging copy before production. Do not expose the virtual environment or credentials. The public key is intentionally public.

1. Copy dashboard_transport.py, dashboard_bridge.py and patch_bot.py into the bot directory; retain the root-owned backup and service ownership.
2. Install cryptography into the existing virtual environment.
3. Run the tests in a separate directory and run patch_bot.py against a copy of the current server.py. Verify with py_compile.
4. Apply to the real server.py only after backup, restart only sifu-telegram-bot.service, confirm health, and test both sources with dedicated test keys.
5. In the event of regression, restore the timestamped server.py backup, preserving service ownership, and restart the bot.

The current source's `/verify` route remains the only client activation endpoint. No Nginx or Dashboard source edits are necessary. All API requests to the Dashboard are restricted to licensing endpoints. No Apple-device or code-signing entitlement changes are included.

Local mock tests cover envelope integrity, request encryption, plain-response rejection, no-proof denial, authorization, revocation, and legacy client compatibility. Live server, signed-device, and Xcode builds must still be verified.

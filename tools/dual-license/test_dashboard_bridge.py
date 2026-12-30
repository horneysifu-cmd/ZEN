import base64
import unittest
from unittest.mock import patch
from datetime import datetime, timezone, timedelta
import uuid
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
import dashboard_bridge as b

class BridgeTest(unittest.TestCase):
    def setUp(self):
        b.pending.clear()
        b.authorized.clear()
        self.device=uuid.uuid4().hex
        self.installation=str(uuid.uuid4())
        p=ec.generate_private_key(ec.SECP256R1()).public_key().public_bytes(Encoding.X962,PublicFormat.UncompressedPoint)
        self.data={"dashboard_protocol":1,"dashboard_installation":self.installation,
                   "dashboard_public_key":base64.b64encode(p).decode(),
                   "model":"iPhone","ios":"18.0","system_build":"22A","app_version":"3.0","app_build":"1"}
        future=(datetime.now(timezone.utc)+timedelta(hours=1)).isoformat()
        self.start=(200,{"activation_id":"activation","poll_token":"poll",
                         "challenge_id":"challenge","challenge":"cHJvb2Y="})
        self.finish=(200,{"status":"active","credentials":{"access_token":"dashboard-token",
                     "access_expires_at":future,"profile":{"udid":str(uuid.UUID(self.device)),
                     "expires_at":future}}})
        self.mint=lambda k,d,e:("bot-token","enc-key")
    def test_valid_then_live_unauthorized(self):
        with patch.object(b,"request_license",side_effect=[self.start,self.finish,(200,{"lease":"valid"}),(401,{"error":"Unauthorized"})]):
            a=b.login(self.data,"KEY",self.device,self.mint)
            self.assertFalse(a["valid"])
            data={**self.data,"dashboard_continuation":a["dashboard_continuation"],"dashboard_signature":"sig"}
            result=b.login(data,"KEY",self.device,self.mint)
            self.assertTrue(result["valid"])
            proof={"x-tola-installation-id":self.installation,"x-tola-timestamp":"1234567890","x-tola-nonce":"abc","x-tola-proof":"sig"}
            self.assertTrue(b.authorize("KEY",self.device,"bot-token",proof))
            self.assertFalse(b.authorize("KEY",self.device,"bot-token",proof))
            self.assertFalse(b.authorize("KEY","other-device","bot-token",proof))
    def test_no_proof_no_session(self):
        with patch.object(b,"request_license",return_value=self.start):
            a=b.login(self.data,"KEY",self.device,self.mint)
            self.assertFalse(a["valid"])
            self.assertEqual(b.authorized,{})
    def test_old_client_invalid(self):
        with patch.object(b,"request_license") as network:
            self.assertFalse(b.login({},"KEY",self.device,self.mint)["valid"])
            network.assert_not_called()

if __name__=="__main__":
    unittest.main()

"""Tests for the notifier. No real WhatsApp or CrowdSec is contacted:
send_whatsapp is replaced with a recorder. Run: python -m unittest test_app -v
"""
import json
import os
import unittest

os.environ.update(
    WEBHOOK_TOKEN="secret-token",
    WHATSAPP_TOKEN="not-a-real-token",
    WHATSAPP_PHONE_NUMBER_ID="123456",
    WHATSAPP_TO="9665000000, 9665111111",
    DEDUP_TTL="0",
)

import app as notifier

RAW = json.dumps([{
    "scenario": "crowdsecurity/ssh-bf",
    "decisions": [{"value": "8.8.4.4", "scope": "Ip"}],
    "source": {"ip": "8.8.4.4", "cn": "US", "as_name": "GOOGLE"},
    "events_count": 7,
}]).encode()

FLAT = json.dumps({"alerts": [{
    "scenario": "custom/ssh-validator", "ip": "9.9.9.9",
    "country": "NL", "as_name": "EXAMPLE", "events_count": 60,
}]}).encode()


class T(unittest.TestCase):
    def setUp(self):
        self.sent = []
        notifier.send_whatsapp = lambda to, a: self.sent.append((to, a)) or (200, "ok")
        notifier._recent.clear()
        self.c = notifier.app.test_client()

    def test_raw_crowdsec_array_is_parsed(self):
        a = notifier.alerts_from_body(RAW)
        self.assertEqual(len(a), 1)
        self.assertEqual((a[0]["ip"], a[0]["country"], a[0]["as_name"]), ("8.8.4.4", "US", "GOOGLE"))

    def test_flat_shape_is_parsed(self):
        a = notifier.alerts_from_body(FLAT)
        self.assertEqual((a[0]["scenario"], a[0]["ip"], a[0]["count"]), ("custom/ssh-validator", "9.9.9.9", 60))

    def test_bad_body_is_rejected(self):
        self.assertIsNone(notifier.alerts_from_body(b"not json"))

    def test_message_has_the_fields(self):
        msg = notifier.format_message({"scenario": "s", "ip": "1.2.3.4", "country": "SA", "count": 3, "as_name": ""})
        self.assertIn("1.2.3.4", msg)
        self.assertIn("s", msg)

    def test_wrong_token_is_401(self):
        r = self.c.post("/crowdsec", data=RAW, headers={"X-Webhook-Token": "wrong"})
        self.assertEqual(r.status_code, 401)
        self.assertEqual(self.sent, [])

    def test_good_request_sends_to_every_recipient(self):
        r = self.c.post("/crowdsec", data=RAW, headers={"X-Webhook-Token": "secret-token",
                                                        "Content-Type": "application/json"})
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.get_json()["sent"], 1)
        self.assertEqual([to for to, _ in self.sent], ["9665000000", "9665111111"])

    def test_dedup_suppresses_a_repeat(self):
        os.environ["DEDUP_TTL"] = "300"
        try:
            self.c.post("/crowdsec", data=RAW, headers={"X-Webhook-Token": "secret-token"})
            self.c.post("/crowdsec", data=RAW, headers={"X-Webhook-Token": "secret-token"})
            self.assertEqual(len(self.sent), 2)  # 2 recipients, one alert, sent once
        finally:
            os.environ["DEDUP_TTL"] = "0"

    def test_template_payload_has_four_parameters(self):
        os.environ.update(USE_TEMPLATE="1", TEMPLATE_NAME="cs_alert", TEMPLATE_LANG="ar")
        try:
            p = notifier.whatsapp_payload("9665000000", {"scenario": "s", "ip": "1.2.3.4",
                                                         "country": "SA", "count": 3, "as_name": ""})
            self.assertEqual(p["type"], "template")
            self.assertEqual(len(p["template"]["components"][0]["parameters"]), 4)
        finally:
            os.environ.pop("USE_TEMPLATE")


if __name__ == "__main__":
    unittest.main()

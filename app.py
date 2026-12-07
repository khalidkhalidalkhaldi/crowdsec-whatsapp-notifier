#!/usr/bin/env python3
"""crowdsec-whatsapp-notifier — forward CrowdSec alerts to WhatsApp.

CrowdSec ships notification plugins for Slack, email, Splunk and a generic HTTP
plugin, but none for WhatsApp. This small service receives CrowdSec's HTTP
notification and sends a short message through the WhatsApp Cloud API, so a
self-hoster gets an alert on their phone the moment an attacker is blocked.

It runs on the same host as CrowdSec (or on a private network beside it) and is
not meant to be exposed to the internet. The CrowdSec HTTP plugin authenticates
with a shared token; see crowdsec/http.yaml for the matching configuration.

Configuration (environment variables):
  WEBHOOK_TOKEN               required. Shared secret; must equal the
                              X-Webhook-Token header CrowdSec sends.
  WHATSAPP_TOKEN              required. WhatsApp Cloud API access token.
  WHATSAPP_PHONE_NUMBER_ID    required. The sender's phone-number id.
  WHATSAPP_TO                 required. One or more recipient numbers in
                              international format, comma separated
                              (e.g. 9665XXXXXXXX).
  WHATSAPP_API_VERSION        optional, default v21.0.
  MESSAGE_LANG                optional: ar (default), en, or both.
  DEDUP_TTL                   optional, seconds to suppress a repeat alert for
                              the same (scenario, ip). Default 300. 0 disables.
  USE_TEMPLATE               optional. "1" to send a pre-approved template
                              instead of free text (needed to reach a user who
                              has not messaged the sender in the last 24 hours;
                              see the README's note on the 24-hour window).
  TEMPLATE_NAME, TEMPLATE_LANG   the template name and language code, when
                              USE_TEMPLATE is on. The template must take four
                              body parameters: scenario, ip, country, count.
  PORT                        optional, default 8787.

No secret is ever logged.
"""
import json
import os
import sys
import time
import urllib.request
import urllib.error

from flask import Flask, request, jsonify

app = Flask(__name__)

API_ROOT = "https://graph.facebook.com"
_recent = {}  # (scenario, ip) -> epoch of last send, for de-duplication


def env(name, default=None, required=False):
    v = os.environ.get(name, default)
    if required and not v:
        sys.stderr.write("missing required environment variable: %s\n" % name)
        sys.exit(2)
    return v


def recipients():
    return [t.strip() for t in env("WHATSAPP_TO", "", required=True).split(",") if t.strip()]


def alerts_from_body(body):
    """Accept either CrowdSec's raw array of alerts or the {"alerts":[...]} shape
    produced by the format in crowdsec/http.yaml. Returns a list of flat dicts."""
    try:
        data = json.loads(body.decode("utf-8")) if isinstance(body, (bytes, bytearray)) else body
    except (ValueError, AttributeError):
        return None
    if isinstance(data, dict) and "alerts" in data:
        data = data["alerts"]
    if not isinstance(data, list):
        return None
    out = []
    for a in data:
        if not isinstance(a, dict):
            continue
        # Our format emits flat keys; raw CrowdSec alerts are nested. Support both.
        source = a.get("source") or a.get("Source") or {}
        decisions = a.get("decisions") or a.get("Decisions") or []
        first = decisions[0] if decisions and isinstance(decisions[0], dict) else {}
        out.append({
            "scenario": str(a.get("scenario") or a.get("Scenario") or "?"),
            "ip": str(a.get("ip") or source.get("ip") or source.get("IP")
                      or first.get("value") or first.get("Value") or "?"),
            "country": str(a.get("country") or source.get("cn") or source.get("Cn") or ""),
            "as_name": str(a.get("as_name") or source.get("as_name") or source.get("AsName") or ""),
            "count": a.get("events_count") or a.get("EventsCount") or "",
        })
    return out


def format_message(a):
    lang = env("MESSAGE_LANG", "ar")
    ip, scen, cn = a["ip"], a["scenario"], a["country"]
    cnt, asn = a["count"], a["as_name"]
    ar = ("🚨 تنبيه CrowdSec\n"
          "النوع: %s\n"
          "العنوان: %s\n"
          "الدولة: %s\n"
          "الأحداث: %s%s") % (scen, ip, cn or "غير معروف", cnt or "?",
                               ("\n" + asn) if asn else "")
    en = ("🚨 CrowdSec alert\n"
          "scenario: %s\n"
          "ip: %s\n"
          "country: %s\n"
          "events: %s%s") % (scen, ip, cn or "unknown", cnt or "?",
                             ("\n" + asn) if asn else "")
    if lang == "en":
        return en
    if lang == "both":
        return ar + "\n—\n" + en
    return ar


def whatsapp_payload(to, a):
    if env("USE_TEMPLATE", "") == "1":
        params = [a["scenario"], a["ip"], a["country"] or "unknown", str(a["count"] or "?")]
        return {
            "messaging_product": "whatsapp", "to": to, "type": "template",
            "template": {
                "name": env("TEMPLATE_NAME", "", required=True),
                "language": {"code": env("TEMPLATE_LANG", "ar")},
                "components": [{"type": "body",
                                "parameters": [{"type": "text", "text": p} for p in params]}],
            },
        }
    return {"messaging_product": "whatsapp", "to": to, "type": "text",
            "text": {"body": format_message(a)}}


def send_whatsapp(to, a):
    url = "%s/%s/%s/messages" % (API_ROOT, env("WHATSAPP_API_VERSION", "v21.0"),
                                 env("WHATSAPP_PHONE_NUMBER_ID", required=True))
    body = json.dumps(whatsapp_payload(to, a)).encode("utf-8")
    req = urllib.request.Request(url, data=body, method="POST")
    req.add_header("Authorization", "Bearer %s" % env("WHATSAPP_TOKEN", required=True))
    req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            return r.status, r.read(300).decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        # The WhatsApp error body helps the operator (e.g. the 24-hour window),
        # and never contains our token.
        return e.code, e.read(300).decode("utf-8", "replace")
    except urllib.error.URLError as e:
        return 0, str(e.reason)[:300]


def should_send(a):
    ttl = int(env("DEDUP_TTL", "300"))
    if ttl <= 0:
        return True
    key, now = (a["scenario"], a["ip"]), time.time()
    for k, t in list(_recent.items()):
        if now - t > ttl:
            del _recent[k]
    if key in _recent:
        return False
    _recent[key] = now
    return True


@app.route("/healthz")
def healthz():
    return "ok", 200


@app.route("/crowdsec", methods=["POST"])
def crowdsec():
    if request.headers.get("X-Webhook-Token", "") != env("WEBHOOK_TOKEN", required=True):
        return jsonify(error="unauthorized"), 401
    alerts = alerts_from_body(request.get_data())
    if alerts is None:
        return jsonify(error="bad body"), 400
    sent = skipped = failed = 0
    for a in alerts:
        if not should_send(a):
            skipped += 1
            continue
        ok = True
        for to in recipients():
            code, _ = send_whatsapp(to, a)
            if not 200 <= code < 300:
                ok = False
        sent += ok
        failed += (not ok)
    app.logger.info("alerts=%d sent=%d skipped=%d failed=%d", len(alerts), sent, skipped, failed)
    return jsonify(alerts=len(alerts), sent=sent, skipped=skipped, failed=failed), 200


if __name__ == "__main__":
    # Fail fast if the required configuration is missing.
    for name in ("WEBHOOK_TOKEN", "WHATSAPP_TOKEN", "WHATSAPP_PHONE_NUMBER_ID", "WHATSAPP_TO"):
        env(name, required=True)
    app.run(host="0.0.0.0", port=int(env("PORT", "8787")))

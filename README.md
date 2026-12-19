# crowdsec-whatsapp-notifier

Get a WhatsApp message the moment [CrowdSec](https://www.crowdsec.net/) blocks an
attacker. CrowdSec ships notification plugins for Slack, email and Splunk, but
not WhatsApp. This is a tiny, self-hosted service that receives CrowdSec's HTTP
notification and sends a short alert through the [WhatsApp Cloud API](https://developers.facebook.com/docs/whatsapp/cloud-api/).

- One small file (`app.py`), one dependency (Flask).
- Runs beside CrowdSec; **not** meant to face the internet.
- Each operator uses **their own** WhatsApp credentials. This project stores none.
- MIT licensed.

> **Status:** v1. Works with the CrowdSec HTTP notification plugin. Tested with
> `python -m unittest`. Not affiliated with CrowdSec or Meta.

---

## How it works

```
CrowdSec  --(HTTP notification, JSON)-->  this service  --(Cloud API)-->  WhatsApp
```

CrowdSec's HTTP plugin POSTs your alerts to this service with a shared-secret
header. The service formats a short message and sends it to each recipient.

## Quick start (Docker)

```bash
git clone https://github.com/khalidkhalidalkhaldi/crowdsec-whatsapp-notifier crowdsec-whatsapp-notifier
cd crowdsec-whatsapp-notifier
cp .env.example .env
# edit .env: WEBHOOK_TOKEN, WHATSAPP_TOKEN, WHATSAPP_PHONE_NUMBER_ID, WHATSAPP_TO
docker compose up -d --build
```

Then on the CrowdSec host:

1. Copy `crowdsec/http.yaml` to `/etc/crowdsec/notifications/http.yaml`.
   Set `X-Webhook-Token` to the same value as `WEBHOOK_TOKEN`, and set `url` to
   where this service runs.
2. Add `whatsapp_http` to the `notifications:` list of a profile in
   `/etc/crowdsec/profiles.yaml` (see `crowdsec/profiles-snippet.yaml`).
3. `sudo systemctl reload crowdsec` (or restart the CrowdSec container).

Test it end to end:

```bash
sudo cscli notifications test whatsapp_http
```

## Run without Docker

```bash
pip install -r requirements.txt
set -a; . ./.env; set +a
python app.py
```

## Configuration

| Variable | Required | Meaning |
|---|---|---|
| `WEBHOOK_TOKEN` | yes | Shared secret; must equal `X-Webhook-Token` in `http.yaml`. |
| `WHATSAPP_TOKEN` | yes | WhatsApp Cloud API access token. |
| `WHATSAPP_PHONE_NUMBER_ID` | yes | The sender phone-number id. |
| `WHATSAPP_TO` | yes | Recipient numbers, international format, comma separated. |
| `WHATSAPP_API_VERSION` | no | Default `v21.0`. |
| `MESSAGE_LANG` | no | `ar` (default), `en`, or `both`. |
| `DEDUP_TTL` | no | Seconds to suppress a repeat of the same scenario+ip. Default 300. |
| `USE_TEMPLATE`, `TEMPLATE_NAME`, `TEMPLATE_LANG` | no | Send an approved template instead of free text (see the 24-hour note). |
| `PORT` | no | Default 8787. |

## The 24-hour window (important)

WhatsApp only lets you send **free-text** messages to someone who has messaged
your sender number in the last 24 hours. Security alerts usually go to a phone
that never messages the bot, so after 24 hours free text is rejected with an
error like *"Message failed to send because more than 24 hours have passed..."*.

Two ways to handle it:
- **Template mode** (recommended for alerts): create an approved template with
  four body parameters (scenario, ip, country, count) and set `USE_TEMPLATE=1`.
  Templates are delivered at any time.
- Or have the recipient send any message to the sender number; free text then
  works for the next 24 hours. Fine for testing, not for production.

## Security notes

- Keep the service on a private network or bound to localhost. Do **not** expose
  port 8787 publicly.
- `WEBHOOK_TOKEN`, `WHATSAPP_TOKEN` and the number id are secrets. They live only
  in `.env`, which is git-ignored. No secret is ever logged.
- The service never executes anything from the payload; it only reads a few
  fields and formats a message.

## What it sends

```
🚨 تنبيه CrowdSec
النوع: crowdsecurity/ssh-bf
العنوان: 203.0.113.7
الدولة: NL
الأحداث: 42
EXAMPLE-ASN
```

## Roadmap

- fail2ban support (an `action.d` script posting the same JSON).
- optional Telegram sink.

## License

MIT — see `LICENSE`.

## Credits

Built for and by [SwiftArab](https://swiftarap.com). CrowdSec and WhatsApp are
trademarks of their respective owners; this project is independent.

# Bhejo

Forward a UPI screenshot, bill or voice note on WhatsApp and Bhejo logs the expense.
*Bas forward karo, hisaab ho gaya.*

## What works now (week 1)

- WhatsApp webhook (Kapso) with signature check and retry-safe idempotency
- Consent message on first contact; nothing is stored before the user says *yes*
- Screenshot reading for **Google Pay, CRED and Paytm** (OCR on CPU, about 1.3 s per image)
  - Paid vs received: refunds reduce spending, other incoming money is not counted as spending
  - Amount cross-checks (Google Pay's "Payment of ₹X completed" card, Paytm's amount in words)
  - Duplicate detection by UPI reference, or amount + payee + minute when the reference isn't visible
- Automatic categories for shops and billers; "Who is this?" for people, remembered per UPI ID
- Commands: `summary`, `undo`, `delete my data` (with confirmation), `help`
- Per-user encryption: each user has their own AES-256 key, wrapped by a master key;
  phone numbers, payee names and notes are encrypted; UTRs and UPI IDs are stored only as keyed hashes
- Daily input limit per user

Coming next: Gemini fallback for unreadable screenshots, PhonePe parser, voice notes (week 2),
dashboard (week 3), family groups and PDF bills (week 4).

## Layout

```
backend/            FastAPI app (deployed to Vercel, region bom1 / Mumbai)
  app/parsing/      OCR text -> ParsedPayment, one parser per UPI app
  app/pipeline.py   what happens to each WhatsApp message
  app/crypto.py     envelope encryption + keyed hashes
  app/repo.py       Supabase (PostgREST) data access, plus an in-memory version for tests
  tests/            pytest; fixtures are anonymised OCR text, never real images
db/migrations/      SQL for Supabase, with Row-Level Security
```

## Run tests

```bash
cd backend
pip install -r requirements-dev.txt
pytest -q
```

## Deploy (Vercel)

1. Import this repo in Vercel as a new project with **Root Directory = `backend`**.
2. Add every variable from `.env.example` under Settings → Environment Variables.
   Generate `MASTER_ENCRYPTION_KEY`, `HMAC_KEY` and `LOGIN_LINK_SECRET` with `openssl rand -base64 32`.
3. Apply `db/migrations/*.sql` to the Supabase project (Mumbai region).
4. In Kapso, point the webhook for `whatsapp.message.received` at
   `https://<your-backend>.vercel.app/webhook/kapso` and copy its signing secret into `KAPSO_WEBHOOK_SECRET`.

## Privacy rules for contributors

- Never commit real screenshots, voice notes or bills (`.gitignore` blocks image, audio and PDF files).
- New test fixtures: run OCR locally, replace every name, phone digit, account digit and reference number, then commit only the text.
- Never log message content or extracted values. Log ids and error codes only.

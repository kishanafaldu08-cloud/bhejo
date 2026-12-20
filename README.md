# Bhejo

Forward a UPI screenshot, bill or voice note on WhatsApp and Bhejo logs the expense.
*Bas forward karo, hisaab ho gaya.*

## What works

**On WhatsApp**
- UPI screenshots: Google Pay, CRED, Paytm (OCR on the server). Paid vs received; refunds reduce spending.
- PDF bills and invoices (text PDFs directly, scanned PDFs through OCR).
- Typed entries in Hinglish: `50 chai, 300 petrol`, `kal 200 doodh`, `teen sau bees ka auto`, `2k kiraya`.
- Voice notes: Kapso's transcript or Groq Whisper; words without an amount become a note on the
  expense logged in the last 10 minutes ("ye mummy ki dawai thi").
- Gemini fallback (optional) for screenshots, bills and sentences the rules can't read. It only
  ever receives masked text: UPI IDs, phone, account and reference numbers are removed first.
- Duplicate detection, automatic categories, "Who is this?" for people (remembered per UPI ID or label).
- Commands: `summary`, `undo`, `dashboard`, `export`, `help`, `delete my data` (with confirmation).
- Family: `family create`, `family invite +91…`, `join`, `ghar` (share last), `family auto on/off`,
  `family summary`, `family leave`. Expenses stay private unless shared.

**Web dashboard** (same backend, `/app`)
- Sign-in by a one-time WhatsApp link (10 minutes, single use, needs a button press so link
  previews can't spend it); signed session cookie for 7 days.
- Month view: totals, comparison with last month, categories, "needs your answer", full list with
  category change (remembered for that payee), share/unshare, delete; family view; CSV export.
- Strict security headers, every value HTML-escaped, own-origin check on every form post,
  CSV formula injection blocked.

**Security**
- Per-user AES-256-GCM keys wrapped by a master key; phone numbers, payee names, notes and group
  names encrypted; UTRs, UPI IDs and phone numbers stored only as keyed hashes.
- Media is processed in memory and never stored. Logs carry ids and error types only.

## Environment variables

See `.env.example`. Optional: `GEMINI_API_KEY` (fallback reading), `GROQ_API_KEY` (voice notes when
Kapso gives no transcript), `DASHBOARD_URL` (defaults to the Vercel production address).

## Live self-test

`GET /internal/selftest` runs the whole pipeline against the real database with two throwaway users
and deletes them afterwards. It answers only on a deployment's own URL (behind Vercel login), never
on the public address.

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
uv sync --group dev
uv run pytest -q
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

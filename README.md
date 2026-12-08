# Data Breach Notification Checker for Morocco v1

**Has a Moroccan company domain been in a data breach? Find out — and know what to do next.**

A defensive Python tool: enter a company domain, see the breaches that
exposed it (breach name, date, number of accounts, types of data leaked,
example leaked addresses), and get a concrete action plan in French and
English — including notifying the people concerned and reporting to the
CNDP (Commission Nationale de contrôle de la protection des Données à
caractère Personnel, Morocco).

> ⚠️ **Legal warning — read this first.**
> Only check domains of companies **you work for or have written permission**
> to check. This tool uses public / legal breach data only — breach names,
> dates, data classes and counts. It contains no passwords, no personal data,
> no stolen content, no exploit code and no attack features.

## Data sources

| Source | When | What you get |
|---|---|---|
| **Bundled demo dataset** (default) | No `HIBP_API_KEY` set | Fake example breaches for 3 fake Moroccan domains — the exact shape of a real answer |
| **Have I Been Pwned API v3** (real) | `HIBP_API_KEY` is set | Real breach list for the domain |

To plug in the real API:

```bash
export HIBP_API_KEY=your_key_here   # Windows: set HIBP_API_KEY=your_key_here
python breach_checker.py check example-shop.ma
```

The key is sent only as an HTTP header and is never written to any file.
If the API call fails, the tool says so and falls back to the demo data.

## Demo data

`data/demo_breaches.json` — fake breaches for fake example domains:

| Domain | Breaches | Accounts |
|---|---|---|
| `example-shop.ma` | 2 (shop + forum) | 15,600 |
| `atlas-it.ma` | 1 | 540 |
| `demo-bank.ma` | 1 | 87,200 |

Any other domain returns "No breach found in the demo dataset" with the
monitoring advice.

## Run it

```bash
cd breach-notification-checker
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python app.py
# Open http://127.0.0.1:3131
```

1. Enter a company domain (try `example-shop.ma`).
2. Read the breaches, the leaked data types and the action plan.
3. Download the Markdown report to share with the company.

## CLI

```bash
python breach_checker.py check example-shop.ma
python breach_checker.py check example-shop.ma --demo    # force demo data
python breach_checker.py check mycompany.ma --report report.md
python breach_checker.py list                            # demo domains
```

## Action plan (summary)

1. Force a password reset for every affected account.
2. Notify the people concerned and tell them exactly what leaked.
3. Report the breach to the CNDP if personal data is involved.
4. Find and close the cause, check for backdoors.
5. Turn on two-factor authentication (2FA).
6. Re-check the domain in 30 days.

## Files

| File | What it does |
|---|---|
| `app.py` | Flask web UI (domain check, history, reports) |
| `breach_checker.py` | Command-line interface |
| `checker.py` | Domain validation, HIBP API client, demo dataset, action plan |
| `db.py` | SQLite check history (`breaches.db`) |
| `data/demo_breaches.json` | Bundled fake breach dataset |
| `templates/`, `static/` | Web UI |
| `tests/test_checker.py` | Unit tests (pytest) |

## Test it

```bash
pip install pytest
pytest -q
python breach_checker.py check example-shop.ma
```

## License

MIT — Mohamed Kadim, 2026. Defensive use only.

---

![Signature — KADIM Mohamed](static/signature.svg)

**BY: KADIM Mohamed**

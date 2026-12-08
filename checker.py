#!/usr/bin/env python3
"""Data Breach Notification Checker for Morocco — core logic.

Defensive / legal only. Enter a company domain and find out whether it
appears in known data breaches, so the company can notify the people
concerned and fix the problem.

Data sources:
  - REAL: Have I Been Pwned API v3 (breaches for a domain), used ONLY when
    HIBP_API_KEY is set in the environment. The key is sent as an HTTP
    header and is never written to any file.
  - DEMO (default): a bundled dataset of FAKE example breaches for fake
    Moroccan example domains (example-shop.ma, atlas-it.ma, demo-bank.ma).
    It shows the exact shape of a real answer and how to plug in the API.

Public / legal data only: breach names, dates, data classes and counts.
No passwords, no personal data, no stolen content — ever.
"""
import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path

import requests

HERE = Path(__file__).parent
DEMO_BREACHES_FILE = HERE / "data" / "demo_breaches.json"

DOMAIN_RE = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)(\.[a-z0-9-]{1,63})*\.[a-z]{2,}$")


def validate_domain(domain):
    """Normalise and validate a domain name, or raise ValueError."""
    domain = (domain or "").strip().lower()
    domain = re.sub(r"^https?://", "", domain)
    domain = domain.split("/")[0].split(":")[0]
    if not domain or not DOMAIN_RE.match(domain):
        raise ValueError(f"Not a valid domain name: {domain!r}")
    return domain


def load_demo_breaches(path=None):
    path = Path(path) if path else DEMO_BREACHES_FILE
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def hibp_enabled():
    return bool(os.environ.get("HIBP_API_KEY"))


def hibp_breaches(domain):
    """Real breach list from HIBP API v3. Requires HIBP_API_KEY.

    Returns a list of breach dicts (same shape as the demo dataset).
    Raises RuntimeError on API failure.
    """
    key = os.environ.get("HIBP_API_KEY")
    try:
        resp = requests.get(
            "https://haveibeenpwned.com/api/v3/breaches",
            params={"domain": domain},
            headers={"hibp-api-key": key,
                     "User-Agent": "Breach-Notification-Checker/1.0"},
            timeout=15)
        resp.raise_for_status()
    except requests.RequestException as exc:
        raise RuntimeError(f"HIBP request failed: {exc}") from exc
    breaches = []
    for b in resp.json():
        breaches.append({
            "name": b.get("Name", ""),
            "title": b.get("Title", b.get("Name", "")),
            "domain": b.get("Domain", domain),
            "breach_date": b.get("BreachDate", ""),
            "pwn_count": b.get("PwnCount", 0),
            "data_classes": b.get("DataClasses", []),
            "description": re.sub(r"<[^>]+>", "", b.get("Description", "")),
            "leaked_emails": [],  # HIBP does not return individual emails here
            "verified": bool(b.get("IsVerified")),
        })
    return breaches


def action_plan(breaches):
    """What to do after a breach — English and French."""
    if not breaches:
        return {
            "en": ["No breach found for this domain. Keep monitoring: re-check "
                   "every month and turn on breach alerts for your domain."],
            "fr": ["Aucune fuite trouvée pour ce domaine. Continuez la surveillance : "
                   "vérifiez chaque mois et activez les alertes de fuite pour votre domaine."],
        }
    total = sum(b.get("pwn_count", 0) for b in breaches)
    classes = sorted({c for b in breaches for c in b.get("data_classes", [])})
    return {
        "en": [
            f"{len(breaches)} breach(es) found, about {total:,} account(s) affected.",
            "1. Contain: force a password reset for every affected account.",
            "2. Notify the people concerned (email / SMS) and tell them exactly "
            "what data leaked: " + ", ".join(classes) + ".",
            "3. Report the breach to the CNDP (Commission Nationale de contrôle "
            "de la protection des Données à caractère Personnel, Morocco) if "
            "personal data is involved.",
            "4. Find and close the cause (unpatched software, weak passwords, "
            "phishing) and check your systems for backdoors.",
            "5. Turn on two-factor authentication (2FA) for all accounts.",
            "6. Monitor the domain again in 30 days.",
        ],
        "fr": [
            f"{len(breaches)} fuite(s) trouvée(s), environ {total:,} compte(s) concerné(s).",
            "1. Contenir : imposer une réinitialisation du mot de passe pour "
            "chaque compte concerné.",
            "2. Prévenir les personnes concernées (e-mail / SMS) et leur dire "
            "exactement quelles données ont fuité : " + ", ".join(classes) + ".",
            "3. Déclarer la fuite à la CNDP (Commission Nationale de contrôle "
            "de la protection des Données à caractère Personnel, Maroc) si des "
            "données personnelles sont concernées.",
            "4. Trouver et corriger la cause (logiciel non mis à jour, mots de "
            "passe faibles, phishing) et vérifier qu'il n'y a pas de porte dérobée.",
            "5. Activer l'authentification à deux facteurs (2FA) pour tous les comptes.",
            "6. Surveiller à nouveau le domaine dans 30 jours.",
        ],
    }


def check_domain(domain, force_demo=False):
    """Check one company domain. Returns a result dict.

    Source is 'hibp' when the real API was used, 'demo' otherwise.
    """
    domain = validate_domain(domain)
    source = "demo"
    breaches = []
    note = ""
    if hibp_enabled() and not force_demo:
        try:
            breaches = hibp_breaches(domain)
            source = "hibp"
            note = "Real data from the Have I Been Pwned API."
        except RuntimeError as exc:
            note = (f"Real HIBP check failed ({exc}). "
                    "Showing demo data instead — check your key and connection.")
            breaches = load_demo_breaches().get(domain, [])
    else:
        breaches = load_demo_breaches().get(domain, [])
        if hibp_enabled():
            note = "Demo data (you asked for --demo). Set no flag to use the real HIBP API."
        else:
            note = ("Demo data — no HIBP_API_KEY set. Set HIBP_API_KEY to check "
                    "the real Have I Been Pwned database.")
    plan = action_plan(breaches)
    return {
        "domain": domain,
        "source": source,
        "breaches": breaches,
        "breach_count": len(breaches),
        "total_affected": sum(b.get("pwn_count", 0) for b in breaches),
        "data_classes": sorted({c for b in breaches for c in b.get("data_classes", [])}),
        "action_plan_en": plan["en"],
        "action_plan_fr": plan["fr"],
        "note": note,
        "created_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
    }


def report_markdown(result):
    lines = ["# Data Breach Check Report", "",
             f"- **Domain:** {result['domain']}",
             f"- **Source:** {'Have I Been Pwned API (real data)' if result['source'] == 'hibp' else 'Bundled demo dataset'}",
             f"- **Breaches found:** {result['breach_count']}",
             f"- **Accounts affected:** {result['total_affected']:,}",
             f"- **Date:** {result['created_at']}",
             f"- **Note:** {result['note']}", ""]
    if result["breaches"]:
        lines += ["## Breaches", "",
                  "| Breach | Date | Accounts | Data leaked |",
                  "|---|---|---|---|"]
        for b in result["breaches"]:
            lines.append(f"| {b['title']} | {b['breach_date']} | {b['pwn_count']:,} | "
                         f"{', '.join(b['data_classes'])} |")
        for b in result["breaches"]:
            if b.get("leaked_emails"):
                lines += ["", f"### {b['title']} — example leaked addresses (demo data)"]
                lines += [f"- {e}" for e in b["leaked_emails"]]
    else:
        lines += ["## Breaches", "", "No breach found for this domain in the checked source."]
    lines += ["", "## Action plan",
              "", "### English"]
    lines += [f"- {s}" for s in result["action_plan_en"]]
    lines += ["", "### Français"]
    lines += [f"- {s}" for s in result["action_plan_fr"]]
    return "\n".join(lines)

"""Tests for the Data Breach Notification Checker v1.

Uses the bundled demo dataset only — the real HIBP API is tested with a
mocked HTTP response, never the network.
"""
import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent))

from checker import (action_plan, check_domain, hibp_breaches,
                     load_demo_breaches, report_markdown, validate_domain)


def test_demo_dataset_has_three_domains():
    data = load_demo_breaches()
    assert set(data) == {"example-shop.ma", "atlas-it.ma", "demo-bank.ma"}


def test_example_shop_has_two_breaches():
    result = check_domain("example-shop.ma")
    assert result["source"] == "demo"
    assert result["breach_count"] == 2
    assert result["total_affected"] == 12480 + 3120
    assert "Email addresses" in result["data_classes"]
    assert "Passwords" in result["data_classes"]
    assert result["breaches"][0]["leaked_emails"]


def test_atlas_it_one_breach():
    result = check_domain("atlas-it.ma")
    assert result["breach_count"] == 1
    assert result["total_affected"] == 540


def test_unknown_domain_no_breach():
    result = check_domain("no-such-company.ma")
    assert result["breach_count"] == 0
    assert result["total_affected"] == 0
    assert "No breach found" in result["action_plan_en"][0]


def test_domain_validation():
    assert validate_domain("Example-Shop.MA") == "example-shop.ma"
    assert validate_domain("https://example-shop.ma/path") == "example-shop.ma"
    with pytest.raises(ValueError):
        validate_domain("not a domain")
    with pytest.raises(ValueError):
        validate_domain("")


def test_action_plan_mentions_cndp():
    plan = action_plan([{"pwn_count": 10, "data_classes": ["Email addresses"]}])
    joined_en = " ".join(plan["en"])
    joined_fr = " ".join(plan["fr"])
    assert "CNDP" in joined_en
    assert "CNDP" in joined_fr
    assert "password reset" in joined_en
    assert "réinitialisation" in joined_fr


def test_action_plan_no_breach():
    plan = action_plan([])
    assert "No breach found" in plan["en"][0]
    assert "Aucune fuite" in plan["fr"][0]


def test_report_markdown():
    result = check_domain("demo-bank.ma")
    md = report_markdown(result)
    assert "demo-bank.ma" in md
    assert "87,200" in md
    assert "CNDP" in md
    assert "DemoBank" in md
    assert "client@demo-bank.ma" in md


def test_hibp_used_when_key_set(monkeypatch):
    monkeypatch.setenv("HIBP_API_KEY", "demo-key")

    class FakeResp:
        def json(self):
            return [{"Name": "RealBreach", "Title": "Real Breach",
                     "Domain": "example-shop.ma", "BreachDate": "2026-02-01",
                     "PwnCount": 42, "DataClasses": ["Email addresses"],
                     "Description": "<p>Real one.</p>", "IsVerified": True}]
        def raise_for_status(self):
            pass

    import checker
    monkeypatch.setattr(checker.requests, "get", lambda *a, **k: FakeResp())
    result = check_domain("example-shop.ma")
    assert result["source"] == "hibp"
    assert result["breach_count"] == 1
    assert result["total_affected"] == 42


def test_hibp_failure_falls_back_to_demo(monkeypatch):
    monkeypatch.setenv("HIBP_API_KEY", "demo-key")

    import checker
    import requests
    def _boom(*a, **k):
        raise requests.ConnectionError("offline")
    monkeypatch.setattr(checker.requests, "get", _boom)
    result = check_domain("example-shop.ma")
    assert result["source"] == "demo"
    assert result["breach_count"] == 2
    assert "failed" in result["note"]


def test_force_demo_ignores_key(monkeypatch):
    monkeypatch.setenv("HIBP_API_KEY", "demo-key")
    result = check_domain("example-shop.ma", force_demo=True)
    assert result["source"] == "demo"
    assert result["breach_count"] == 2


def test_cli_check_demo_domain(capsys):
    from breach_checker import main
    assert main(["check", "example-shop.ma"]) == 0
    out = capsys.readouterr().out
    assert "example-shop.ma" in out
    assert "2" in out
    assert "CNDP" in out


def test_cli_invalid_domain():
    from breach_checker import main
    assert main(["check", "not a domain"]) == 1


def test_cli_list(capsys):
    from breach_checker import main
    assert main(["list"]) == 0
    out = capsys.readouterr().out
    assert "example-shop.ma" in out
    assert "atlas-it.ma" in out


def test_cli_report_file(tmp_path):
    from breach_checker import main
    report = tmp_path / "report.md"
    assert main(["check", "atlas-it.ma", "--report", str(report)]) == 0
    assert "atlas-it.ma" in report.read_text()


def test_flask_index_and_check():
    import app as appmod
    appmod.app.config["TESTING"] = True
    client = appmod.app.test_client()
    assert client.get("/").status_code == 200
    resp = client.post("/check", data={"domain": "example-shop.ma"})
    assert resp.status_code == 200
    assert b"example-shop.ma" in resp.data
    assert b"2 breach" in resp.data
    resp = client.post("/check", data={"domain": "bad domain!!"})
    assert b"Not a valid domain" in resp.data

"""Web layer for the dual-address experiment."""
from __future__ import annotations

import app as webapp


def test_index_renders_dual_panel_with_both_addresses_and_selector():
    client = webapp.app.test_client()
    resp = client.get("/")
    assert resp.status_code == 200
    body = resp.get_data(as_text=True)
    assert "双地址入口实测" in body
    assert "127.0.0.1" in body
    assert "127.0.0.2" in body
    assert 'name="disabled_entry"' in body
    assert 'value="A"' in body and 'value="B"' in body
    assert "/api/dual/run" in body
    assert "开始双地址三阶段实测" in body


def test_api_dual_run_returns_three_phases_and_all_checks_pass():
    client = webapp.app.test_client()
    resp = client.post(
        "/api/dual/run",
        json={
            "disabled_entry": "B",
            "packets_per_phase": 6,
            "send_interval_ms": 0,
            "receipt_quiet_ms": 100,
            "port": 19103,
        },
    )
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["kind"] == "dual_address"
    assert data["overall_ok"] is True
    assert [p["id"] for p in data["phases"]] == [
        "both_enabled",
        "disable_one",
        "restore",
    ]
    assert data["config"]["disabled_entry"] == "B"
    assert data["config"]["disabled_address"] == "127.0.0.2"

    phase2 = data["phases"][1]
    disabled = next(e for e in phase2["entries"] if e["id"] == "B")
    assert disabled["received_seq"] == []
    assert disabled["receipt_count_probe"] == 0
    assert disabled["discarded_while_disabled"] == 6

    phase3_disabled = next(e for e in data["phases"][2]["entries"] if e["id"] == "B")
    assert phase3_disabled["received_seq"] == [13, 14, 15, 16, 17, 18]
    assert phase3_disabled["receipt_sources"] == ["127.0.0.2:19103"]

    assert all(c["ok"] for c in data["checks"])


def test_api_dual_run_accepts_address_as_selector():
    client = webapp.app.test_client()
    resp = client.post(
        "/api/dual/run",
        json={
            "disabled_entry": "127.0.0.1",
            "packets_per_phase": 4,
            "send_interval_ms": 0,
            "receipt_quiet_ms": 100,
            "port": 19104,
        },
    )
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["config"]["disabled_entry"] == "A"
    p2_a = next(e for e in data["phases"][1]["entries"] if e["id"] == "A")
    assert p2_a["received_seq"] == []
    assert p2_a["discarded_while_disabled"] == 4


def test_api_dual_run_rejects_unknown_entry():
    client = webapp.app.test_client()
    resp = client.post(
        "/api/dual/run", json={"disabled_entry": "C", "port": 19105}
    )
    assert resp.status_code == 400
    assert "无法识别的入口选择" in resp.get_json()["error"]


def test_api_dual_run_rejects_bad_packet_count():
    client = webapp.app.test_client()
    resp = client.post(
        "/api/dual/run", json={"packets_per_phase": 99999, "port": 19106}
    )
    assert resp.status_code == 400
    assert "每阶段包数" in resp.get_json()["error"]

"""Small web UI around udp_probe.run_measurement."""
from __future__ import annotations

import dataclasses

from flask import Flask, jsonify, render_template, request

import dual_link
import udp_probe

app = Flask(__name__)
app.json.ensure_ascii = False

DEFAULTS = udp_probe.ProbeConfig()
DUAL_DEFAULTS = dual_link.DualDemoConfig()


def _config_from_request(payload: dict) -> udp_probe.ProbeConfig:
    def pick(key: str, default: int) -> int:
        raw = payload.get(key, default)
        if isinstance(raw, bool) or raw is None:
            return default
        if isinstance(raw, int):
            return raw
        text = str(raw).strip()
        if text == "":
            return default
        if not text.lstrip("+-").isdigit():
            raise ValueError(f"{key} 必须是整数")
        return int(text)

    cfg = udp_probe.ProbeConfig(
        packet_count=pick("packet_count", DEFAULTS.packet_count),
        skip_spec=str(payload.get("skip_spec", DEFAULTS.skip_spec)),
        pause_ms=pick("pause_ms", DEFAULTS.pause_ms),
        drain_quiet_ms=pick("drain_quiet_ms", DEFAULTS.drain_quiet_ms),
        drain_timeout_ms=pick("drain_timeout_ms", DEFAULTS.drain_timeout_ms),
        small_request=pick("small_request", DEFAULTS.small_request),
        large_request=pick("large_request", DEFAULTS.large_request),
        payload_bytes=pick("payload_bytes", DEFAULTS.payload_bytes),
    )
    return cfg.validate()


def _dual_config_from_request(payload: dict) -> dual_link.DualDemoConfig:
    def pick_int(key: str, default: int) -> int:
        raw = payload.get(key, default)
        if isinstance(raw, bool) or raw is None:
            return default
        if isinstance(raw, int):
            return raw
        text = str(raw).strip()
        if text == "":
            return default
        if not text.lstrip("+-").isdigit():
            raise ValueError(f"{key} 必须是整数")
        return int(text)

    disabled = payload.get("disabled_entry", DUAL_DEFAULTS.disabled_entry)
    cfg = dual_link.DualDemoConfig(
        disabled_entry=str(disabled).strip() or DUAL_DEFAULTS.disabled_entry,
        packets_per_phase=pick_int("packets_per_phase", DUAL_DEFAULTS.packets_per_phase),
        send_interval_ms=pick_int("send_interval_ms", DUAL_DEFAULTS.send_interval_ms),
        receipt_quiet_ms=pick_int("receipt_quiet_ms", DUAL_DEFAULTS.receipt_quiet_ms),
        settle_timeout_ms=pick_int("settle_timeout_ms", DUAL_DEFAULTS.settle_timeout_ms),
        port=pick_int("port", DUAL_DEFAULTS.port),
        payload_bytes=pick_int("payload_bytes", DUAL_DEFAULTS.payload_bytes),
    )
    return cfg.validate()


@app.get("/")
def index():
    return render_template(
        "index.html",
        defaults=dataclasses.asdict(DEFAULTS),
        rmem_max=udp_probe.read_sysctl("net.core.rmem_max"),
        dual_defaults=dataclasses.asdict(DUAL_DEFAULTS),
        dual_entries=[dataclasses.asdict(e) for e in dual_link.ENTRIES],
        dual_phases=dual_link.PHASE_META,
    )


@app.post("/api/run")
def api_run():
    payload = request.get_json(silent=True) or request.form.to_dict()
    try:
        cfg = _config_from_request(payload)
        result = udp_probe.run_measurement(cfg)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    return jsonify(result)


@app.post("/api/dual/run")
def api_dual_run():
    payload = request.get_json(silent=True) or request.form.to_dict()
    try:
        cfg = _dual_config_from_request(payload)
        result = dual_link.run_dual_demo(cfg)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    except RuntimeError as exc:
        # 端口绑定/平台能力等环境问题：返回 500 并给出可读信息。
        return jsonify({"error": f"双地址实测无法启动：{exc}"}), 500
    return jsonify(result)


@app.get("/healthz")
def healthz():
    return jsonify({"ok": True})


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8080, threaded=True)

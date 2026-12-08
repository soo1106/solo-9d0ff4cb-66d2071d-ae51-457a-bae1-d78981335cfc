"""Tests for the dual-address ingress experiment (dual_link).

The live cases really bind 127.0.0.1/127.0.0.2 on one UDP port and exercise the
three-phase disable/restore state machine over loopback.
"""
from __future__ import annotations

import socket
import time

import pytest

import dual_link


def test_normalize_entry_accepts_ids_aliases_and_addresses():
    assert dual_link.normalize_entry("A") == "A"
    assert dual_link.normalize_entry("a") == "A"
    assert dual_link.normalize_entry("1") == "A"
    assert dual_link.normalize_entry("127.0.0.1") == "A"
    assert dual_link.normalize_entry("B") == "B"
    assert dual_link.normalize_entry("2") == "B"
    assert dual_link.normalize_entry("127.0.0.2") == "B"
    with pytest.raises(ValueError):
        dual_link.normalize_entry("C")
    with pytest.raises(ValueError):
        dual_link.normalize_entry(None)


def test_config_validation_bounds():
    cfg = dual_link.DualDemoConfig(packets_per_phase=0)
    with pytest.raises(ValueError):
        cfg.validate()
    cfg = dual_link.DualDemoConfig(port=80)
    with pytest.raises(ValueError):
        cfg.validate()
    cfg = dual_link.DualDemoConfig(disabled_entry="Z")
    with pytest.raises(ValueError):
        cfg.validate()


def test_parse_pktinfo_destination_reads_in_pktinfo():
    cmsg = dual_link.PKTINFO_STRUCT.pack(
        7,
        socket.inet_aton("127.0.0.2"),
        socket.inet_aton("127.0.0.1"),
    )
    dst, spec = dual_link.parse_pktinfo_destination(
        [(dual_link.IPPROTO_IP, dual_link.IP_PKTINFO, cmsg)]
    )
    assert dst == "127.0.0.1"  # ipi_addr is the actual header destination
    assert spec == "127.0.0.2"  # ipi_spec_dst is the local/source address


def test_run_dual_demo_disables_entry_b_and_proves_no_backfill():
    cfg = dual_link.DualDemoConfig(
        disabled_entry="B",
        packets_per_phase=8,
        send_interval_ms=0,
        receipt_quiet_ms=120,
        port=19100,
    )
    report = dual_link.run_dual_demo(cfg)

    assert report["overall_ok"] is True, [c for c in report["checks"] if not c["ok"]]
    assert [p["id"] for p in report["phases"]] == list(dual_link.PHASE_ORDER)
    p1, p2, p3 = report["phases"]

    # Sequence blocks are contiguous and identical for both destinations.
    assert p1["sent_seq"] == list(range(1, 9))
    assert p2["sent_seq"] == list(range(9, 17))
    assert p3["sent_seq"] == list(range(17, 25))
    for phase in report["phases"]:
        assert phase["entries"][0]["sent_seq"] == phase["entries"][1]["sent_seq"] == phase["sent_seq"]
        assert phase["settled"] is True
        assert phase["processed_packets"] == 2 * 8

    by_id = {e["id"]: e for e in p1["entries"]}
    assert by_id["A"]["received_seq"] == list(range(1, 9))
    assert by_id["B"]["received_seq"] == list(range(1, 9))
    assert by_id["A"]["receipt_sources"] == ["127.0.0.1:19100"]
    assert by_id["B"]["receipt_sources"] == ["127.0.0.2:19100"]
    assert all(rc["echo_address"] == "127.0.0.1" for rc in by_id["A"]["receipts"])
    assert all(rc["echo_address"] == "127.0.0.2" for rc in by_id["B"]["receipts"])

    # Phase 2: only B stops; its packets arrived (discard counter) but were not
    # accounted and produced zero receipts.
    by_id = {e["id"]: e for e in p2["entries"]}
    assert by_id["A"]["enabled"] is True
    assert by_id["A"]["received_seq"] == list(range(9, 17))
    assert by_id["A"]["receipt_count_probe"] == 8
    assert by_id["A"]["receipt_sources"] == ["127.0.0.1:19100"]
    assert by_id["B"]["enabled"] is False
    assert by_id["B"]["received_seq"] == []
    assert by_id["B"]["received_count"] == 0
    assert by_id["B"]["receipt_count_probe"] == 0
    assert by_id["B"]["receipt_sources"] == []
    assert by_id["B"]["discarded_while_disabled"] == 8

    # Phase 3: B is restored and receives exactly the new block; phase-2 numbers
    # never appear (no backfill, no late receipts).
    by_id = {e["id"]: e for e in p3["entries"]}
    assert by_id["B"]["enabled"] is True
    assert by_id["B"]["received_seq"] == list(range(17, 25))
    assert by_id["B"]["receipt_sources"] == ["127.0.0.2:19100"]
    assert set(by_id["B"]["received_seq"]).isdisjoint(set(range(9, 17)))
    assert by_id["A"]["received_seq"] == list(range(17, 25))

    # Every declared check passes and the report carries the required evidence.
    assert {c["id"] for c in report["checks"]} >= {
        "same_number_dual_send",
        "phase1_both_enabled",
        "phase2_selected_stopped",
        "phase3_restore_new_only",
        "receipt_source_matches_destination",
        "no_backfill_across_phases",
    }
    assert all(c["ok"] for c in report["checks"])
    assert report["send_errors"] == []


def test_run_dual_demo_disables_entry_a_symmetrically():
    cfg = dual_link.DualDemoConfig(
        disabled_entry="A",
        packets_per_phase=5,
        send_interval_ms=0,
        receipt_quiet_ms=100,
        port=19101,
    )
    report = dual_link.run_dual_demo(cfg)
    assert report["overall_ok"] is True, report["conclusion"]

    p2 = report["phases"][1]
    a = next(e for e in p2["entries"] if e["id"] == "A")
    b = next(e for e in p2["entries"] if e["id"] == "B")
    assert a["received_seq"] == []
    assert a["receipt_count_probe"] == 0
    assert a["discarded_while_disabled"] == 5
    assert b["received_seq"] == list(range(6, 11))
    assert b["receipt_sources"] == ["127.0.0.2:19101"]

    p3_a = next(e for e in report["phases"][2]["entries"] if e["id"] == "A")
    assert p3_a["received_seq"] == list(range(11, 16))
    assert p3_a["receipt_sources"] == ["127.0.0.1:19101"]


def test_collector_phase_state_machine_discards_then_restores():
    """Drive the collector directly across phases with a raw probe socket."""
    import select as _select

    port = 19102
    run_id = 0xABCDEF
    with dual_link.DualCollector(port).start(run_id) as collector:
        assert collector.port == port
        probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        probe.settimeout(2)
        try:
            collector.begin_phase("t1", None, 3)
            for seq in (1, 2, 3):
                pkt = dual_link.build_telemetry(run_id, seq, 32)
                probe.sendto(pkt, (dual_link.ENTRY_A_ADDRESS, port))
                probe.sendto(pkt, (dual_link.ENTRY_B_ADDRESS, port))
            assert collector.wait_settled("t1", 3.0)
            snap = collector.snapshot("t1")
            assert snap["accounts"]["A"]["received_seq"] == [1, 2, 3]
            assert snap["accounts"]["B"]["received_seq"] == [1, 2, 3]

            # Drain and discard phase-1 receipts so they cannot leak into t2.
            import select as _select
            probe.setblocking(False)
            quiet_deadline = time.monotonic() + 0.5
            while time.monotonic() < quiet_deadline:
                ready, _, _ = _select.select([probe], [], [], 0.05)
                if not ready:
                    break
                try:
                    probe.recvmsg(65536, 256)
                except BlockingIOError:
                    pass

            collector.begin_phase("t2", "B", 2)
            for seq in (4, 5):
                pkt = dual_link.build_telemetry(run_id, seq, 32)
                probe.sendto(pkt, (dual_link.ENTRY_A_ADDRESS, port))
                probe.sendto(pkt, (dual_link.ENTRY_B_ADDRESS, port))
            assert collector.wait_settled("t2", 3.0)
            snap = collector.snapshot("t2")
            assert snap["accounts"]["A"]["received_seq"] == [4, 5]
            assert snap["accounts"]["B"]["received_seq"] == []
            assert snap["accounts"]["B"]["discarded_while_disabled"] == 2

            # Drain the two phase-2 A receipts and assert their sources.
            probe.settimeout(2)
            sources = []
            got_seqs = []
            deadline = time.monotonic() + 2
            while len(sources) < 2 and time.monotonic() < deadline:
                data, _anc, _flags, peer = probe.recvmsg(65536, 256)
                if len(data) >= dual_link.RECEIPT_HEADER.size:
                    _run, seq, magic, _echo = dual_link.RECEIPT_HEADER.unpack_from(data)
                    if magic == dual_link.RECEIPT_MAGIC and seq in (4, 5):
                        sources.append(peer[0])
                        got_seqs.append(seq)
            assert sorted(got_seqs) == [4, 5]
            assert len(sources) == 2
            assert set(sources) == {"127.0.0.1"}

            collector.begin_phase("t3", None, 1)
            pkt = dual_link.build_telemetry(run_id, 6, 32)
            probe.sendto(pkt, (dual_link.ENTRY_A_ADDRESS, port))
            probe.sendto(pkt, (dual_link.ENTRY_B_ADDRESS, port))
            assert collector.wait_settled("t3", 3.0)
            snap = collector.snapshot("t3")
            assert snap["accounts"]["B"]["received_seq"] == [6]
            assert snap["accounts"]["A"]["received_seq"] == [6]
        finally:
            probe.close()

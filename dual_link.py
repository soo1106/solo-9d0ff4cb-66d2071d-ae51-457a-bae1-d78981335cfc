"""双地址入口实测：同一 UDP 端口、回环上的两个入口地址。

场景建模
--------
采集机用**同一个 UDP 端口**接两组遥测，两组入口在 Linux 回环上对应两个地址：

* 入口 A：``127.0.0.1``（回环主地址）
* 入口 B：``127.0.0.2``（同属 127.0.0.0/8 回环段的第二地址）

设备（探针）从**同一个 UDP 套接字**向两个地址发送**同序号**的数据包；采集端用
一个绑定 ``0.0.0.0:<port>`` 的套接字配合 ``IP_PKTINFO`` / ``recvmsg`` 读出每个
报文**实际到达的目的地址**，按目的地址分别记账，并用 ``sendmsg`` 携带
``IP_PKTINFO`` 控制回执源地址——回执从该报文的目的地址发出。探针在同一个套接字
上收回执，因此能直接看到回执的源地址是 ``127.0.0.1:<port>`` 还是
``127.0.0.2:<port>``，以此辨认入口。

三阶段编排（一次运行内顺序执行，采集端套接字与探针套接字全程不变）：

1. ``both_enabled``：两个入口都启用，各自收到同一序号块；
2. ``disable_one``：仅选中入口停用——采集端读到期报文后直接丢弃，**不记账、
   不回执**（丢弃计数可证明包确实到达了采集端）；另一入口照常；
3. ``restore``：选中入口恢复，只对恢复后到达的新序号记账/回执；阶段二期间
   被丢弃的序号永远不会补记或补发回执。

本模块不依赖 Flask，可被网页层、pytest 和命令行共同使用。
"""

from __future__ import annotations

import random
import select
import socket
import struct
import threading
import time
from dataclasses import dataclass, field
from typing import Any

# Linux 上 IP_PKTINFO 的数值为 8；部分 Python 构建不导出该常量。
IP_PKTINFO = getattr(socket, "IP_PKTINFO", 8)
IPPROTO_IP = socket.IPPROTO_IP

DUAL_MAGIC = 0x4455414C          # 遥测包标识（"DUAL"）
RECEIPT_MAGIC = 0x52435054       # 回执包标识（"RCPT"）
HEADER = struct.Struct("<QII")   # run_id(u64) + seq(u32) + magic(u32)，16 字节
# 回执头：run_id + seq + receipt magic + 采集端记账的目的地址（4 字节）。
RECEIPT_HEADER = struct.Struct("<QII4s")
PKTINFO_STRUCT = struct.Struct("I4s4s")  # in_pktinfo: ifindex + spec_dst + addr

ENTRY_A_ADDRESS = "127.0.0.1"
ENTRY_B_ADDRESS = "127.0.0.2"
DEFAULT_PORT = 9100
MAX_PACKETS_PER_PHASE = 500

# 串行化所有双地址实测：固定端口 + SO_REUSEADDR 下并发运行会让报文在两个采集
# 套接字之间分流，破坏演示的确定性。
_RUN_LOCK = threading.Lock()


@dataclass(frozen=True)
class EntrySpec:
    id: str
    name: str
    address: str
    note: str


ENTRY_A = EntrySpec(
    id="A",
    name="入口 A",
    address=ENTRY_A_ADDRESS,
    note="Linux 回环主地址 127.0.0.1",
)
ENTRY_B = EntrySpec(
    id="B",
    name="入口 B",
    address=ENTRY_B_ADDRESS,
    note="回环段第二地址 127.0.0.2（127.0.0.0/8 均为本机回环）",
)
ENTRIES: tuple[EntrySpec, ...] = (ENTRY_A, ENTRY_B)
ENTRY_BY_ID = {e.id: e for e in ENTRIES}
ENTRY_BY_ADDRESS = {e.address: e for e in ENTRIES}

PHASE_BOTH = "both_enabled"
PHASE_DISABLE = "disable_one"
PHASE_RESTORE = "restore"

PHASE_META: dict[str, dict[str, str]] = {
    PHASE_BOTH: {
        "name": "阶段一 · 双地址启用",
        "description": "两个入口均启用；探针用同一套接字把同序号包分别发往 127.0.0.1 与 127.0.0.2。",
    },
    PHASE_DISABLE: {
        "name": "阶段二 · 停用所选入口",
        "description": "只有选中的入口停止记账与回执；本阶段仍向两个地址各发同号包，"
        "被停用入口的报文到达采集端后直接丢弃。",
    },
    PHASE_RESTORE: {
        "name": "阶段三 · 恢复入口",
        "description": "选中入口恢复记账与回执，只处理恢复后新到的序号；停用期间的包不补记、不补发回执。",
    },
}
PHASE_ORDER = (PHASE_BOTH, PHASE_DISABLE, PHASE_RESTORE)


@dataclass
class DualDemoConfig:
    disabled_entry: str = "B"
    packets_per_phase: int = 12
    send_interval_ms: int = 5
    receipt_quiet_ms: int = 150
    settle_timeout_ms: int = 5_000
    port: int = DEFAULT_PORT
    payload_bytes: int = 32

    def validate(self) -> "DualDemoConfig":
        normalize_entry(self.disabled_entry)
        if not 1 <= self.packets_per_phase <= MAX_PACKETS_PER_PHASE:
            raise ValueError(f"每阶段包数必须在 1..{MAX_PACKETS_PER_PHASE} 之间")
        if not 0 <= self.send_interval_ms <= 1_000:
            raise ValueError("发送间隔必须在 0..1000 毫秒")
        if not 50 <= self.receipt_quiet_ms <= 2_000:
            raise ValueError("回执静默窗口必须在 50..2000 毫秒")
        if not 500 <= self.settle_timeout_ms <= 30_000:
            raise ValueError("阶段收口超时必须在 500..30000 毫秒")
        if not 1024 <= self.port <= 65_535:
            raise ValueError("UDP 端口必须在 1024..65535 之间")
        if not HEADER.size <= self.payload_bytes <= 65_500:
            raise ValueError(f"载荷长度必须在 {HEADER.size}..65500 字节")
        return self

    @property
    def disabled_id(self) -> str:
        return normalize_entry(self.disabled_entry)


def normalize_entry(raw: Any) -> str:
    """把 'A'/'B'、'a'、'1'/'2'、'127.0.0.1'/'127.0.0.2' 归一为入口 id。"""
    if raw is None:
        raise ValueError("必须选择一个要停用的入口（A 或 B）")
    text = str(raw).strip().upper()
    if text in ("A", "1", ENTRY_A_ADDRESS):
        return ENTRY_A.id
    if text in ("B", "2", ENTRY_B_ADDRESS):
        return ENTRY_B.id
    raise ValueError(f"无法识别的入口选择：{raw!r}（可选 A=127.0.0.1 或 B=127.0.0.2）")


def parse_pktinfo_destination(ancdata: list[tuple[int, int, bytes]]) -> tuple[str | None, str | None]:
    """从 recvmsg 的辅助消息中解析 IP_PKTINFO 的 (实际目的地址, 指定源地址)。"""
    for level, ctype, data in ancdata:
        if level == IPPROTO_IP and ctype == IP_PKTINFO and len(data) >= PKTINFO_STRUCT.size:
            _ifindex, spec_dst, dst_addr = PKTINFO_STRUCT.unpack(data[: PKTINFO_STRUCT.size])
            return socket.inet_ntoa(dst_addr), socket.inet_ntoa(spec_dst)
    return None, None


def build_telemetry(run_id: int, seq: int, payload_bytes: int) -> bytes:
    filler = bytes(max(0, payload_bytes - HEADER.size))
    return HEADER.pack(run_id, seq, DUAL_MAGIC) + filler


def build_receipt(run_id: int, seq: int, source_address: str) -> bytes:
    return RECEIPT_HEADER.pack(run_id, seq, RECEIPT_MAGIC, socket.inet_aton(source_address))


@dataclass
class EntryAccount:
    received_seq: list[int] = field(default_factory=list)
    receipts_sent: list[dict[str, Any]] = field(default_factory=list)
    discarded_while_disabled: int = 0
    malformed: int = 0


@dataclass
class PhaseAccount:
    phase_id: str
    disabled_entry: str | None
    expected_packets: int
    processed: int = 0
    accounts: dict[str, EntryAccount] = field(
        default_factory=lambda: {e.id: EntryAccount() for e in ENTRIES}
    )


class DualCollector:
    """单套接字采集端：按 IP_PKTINFO 的实际目的地址分入口记账并从该地址回执。

    一个实例服务一次三阶段演示；读线程在整个运行期间持续运行，因此阶段二被
    停用入口的报文会被即时读出并丢弃，不可能留在队列里等到恢复后补处理。
    """

    def __init__(self, port: int = DEFAULT_PORT) -> None:
        self.requested_port = port
        self.port: int | None = None
        self._sock: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self._condition = threading.Condition()
        self._phase: PhaseAccount | None = None
        self._run_id: int | None = None
        self.bind_note: str | None = None

    # ---- 生命周期 -------------------------------------------------------

    def start(self, run_id: int) -> "DualCollector":
        self._run_id = run_id
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        except OSError as exc:  # 极端平台不支持也不影响主流程
            self.bind_note = f"SO_REUSEADDR 设置失败：{exc}"
        try:
            sock.setsockopt(IPPROTO_IP, IP_PKTINFO, 1)
        except OSError as exc:
            # 没有 PKTINFO 就无法获知实际目的地址；直接失败而不是静默错账。
            sock.close()
            raise RuntimeError(f"当前平台不支持 IP_PKTINFO，无法按实际目的地址分入口记账：{exc}") from exc
        try:
            sock.bind(("0.0.0.0", self.requested_port))
        except OSError as exc:
            sock.close()
            raise RuntimeError(f"采集端 UDP 端口 {self.requested_port} 绑定失败：{exc}") from exc
        self._sock = sock
        self.port = sock.getsockname()[1]
        self._stop.clear()
        self._thread = threading.Thread(target=self._serve, name="dual-collector", daemon=True)
        self._thread.start()
        return self

    def close(self) -> None:
        self._stop.set()
        sock = self._sock
        if self._thread is not None:
            self._thread.join(timeout=2.0)
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass
        self._sock = None
        self._thread = None

    def __enter__(self) -> "DualCollector":
        return self

    def __exit__(self, *_exc: Any) -> None:
        self.close()

    # ---- 阶段控制 -------------------------------------------------------

    def begin_phase(self, phase_id: str, disabled_entry: str | None, packets_per_entry: int) -> PhaseAccount:
        expected = packets_per_entry * len(ENTRIES)  # 每阶段都向两处发包
        account = PhaseAccount(
            phase_id=phase_id,
            disabled_entry=disabled_entry,
            expected_packets=expected,
        )
        with self._condition:
            self._phase = account
        return account

    def wait_settled(self, phase_id: str, timeout_s: float) -> bool:
        """等到该阶段全部报文都被读线程处置（记账/丢弃/畸形计数）。"""
        deadline = time.monotonic() + timeout_s
        with self._condition:
            while True:
                phase = self._phase
                if phase is not None and phase.phase_id == phase_id and phase.processed >= phase.expected_packets:
                    return True
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return False
                self._condition.wait(timeout=min(0.1, remaining))

    def snapshot(self, phase_id: str) -> dict[str, Any]:
        with self._condition:
            phase = self._phase
            if phase is None or phase.phase_id != phase_id:
                raise RuntimeError(f"阶段 {phase_id} 不存在或已切换")
            return {
                "phase_id": phase.phase_id,
                "disabled_entry": phase.disabled_entry,
                "expected_packets": phase.expected_packets,
                "processed": phase.processed,
                "accounts": {
                    eid: {
                        "received_seq": list(acc.received_seq),
                        "receipts_sent": [dict(r) for r in acc.receipts_sent],
                        "discarded_while_disabled": acc.discarded_while_disabled,
                        "malformed": acc.malformed,
                    }
                    for eid, acc in phase.accounts.items()
                },
            }

    # ---- 接收循环 -------------------------------------------------------

    def _serve(self) -> None:
        assert self._sock is not None
        while not self._stop.is_set():
            try:
                ready, _, _ = select.select([self._sock], [], [], 0.2)
            except OSError:
                return
            if not ready:
                continue
            try:
                data, ancdata, _flags, peer = self._sock.recvmsg(65_536, 256)
            except (BlockingIOError, InterruptedError):
                continue
            except OSError:
                if self._stop.is_set():
                    return
                continue
            dst_address, _spec = parse_pktinfo_destination(ancdata)
            self._handle_datagram(data, peer, dst_address)

    def _handle_datagram(self, data: bytes, peer: tuple[str, int], dst_address: str | None) -> None:
        assert self._sock is not None
        with self._condition:
            phase = self._phase
            if phase is None:
                return  # 编排尚未开始或已结束；演示套接字生命周期内不会有其它流量
            account = None
            entry = ENTRY_BY_ADDRESS.get(dst_address or "")
            if entry is not None:
                account = phase.accounts[entry.id]

            # 先解析报文，识别本运行的遥测包。
            valid = False
            seq: int | None = None
            if len(data) >= HEADER.size:
                run_id, parsed_seq, magic = HEADER.unpack_from(data)
                if magic == DUAL_MAGIC and run_id == self._run_id:
                    valid = True
                    seq = parsed_seq

            if not valid or entry is None or seq is None:
                if account is not None:
                    account.malformed += 1
                phase.processed += 1
                self._condition.notify_all()
                return

            disabled = phase.disabled_entry == entry.id
            if disabled:
                # 关键语义：停用入口的报文到此为止——读出即丢弃，不记账、不回执，
                # 也不留在接收队列里，恢复后不可能被补处理。
                account.discarded_while_disabled += 1
                phase.processed += 1
                self._condition.notify_all()
                return

            account.received_seq.append(seq)
            source_address = dst_address or entry.address
            receipt = build_receipt(self._run_id or 0, seq, source_address)
            send_ok, send_error = self._send_receipt(receipt, peer, source_address)
            account.receipts_sent.append(
                {
                    "seq": seq,
                    "source_address": source_address,
                    "source_port": self.port,
                    "ok": send_ok,
                    "error": send_error,
                }
            )
            phase.processed += 1
            self._condition.notify_all()

    def _send_receipt(
        self, receipt: bytes, peer: tuple[str, int], source_address: str
    ) -> tuple[bool, str | None]:
        """用 IP_PKTINFO 辅助消息把回执源地址强制为报文实际目的地址。"""
        assert self._sock is not None
        # in_pktinfo：ifindex=0 由内核选接口；ipi_spec_dst 即出站源地址；
        # 第三个字段填回执对端地址（实测不影响源地址选择）。
        cmsg_data = PKTINFO_STRUCT.pack(
            0, socket.inet_aton(source_address), socket.inet_aton(peer[0])
        )
        try:
            self._sock.sendmsg(
                [receipt],
                [(IPPROTO_IP, IP_PKTINFO, cmsg_data)],
                0,
                peer,
            )
            return True, None
        except OSError as exc:
            # 兜底：普通 sendto 的源地址由路由决定（回环上会是 127.0.0.1），
            # 会破坏 B 入口的源地址归属，因此把错误如实上报而不是伪装成功。
            try:
                self._sock.sendto(receipt, peer)
                return False, f"sendmsg(IP_PKTINFO) 失败（{exc}），已普通 sendto 兜底，回执源地址可能不正确"
            except OSError as exc2:
                return False, f"sendmsg(IP_PKTINFO) 失败：{exc}；兜底 sendto 也失败：{exc2}"


def _drain_probe_receipts(
    probe: socket.socket,
    run_id: int,
    quiet_s: float,
    max_s: float,
) -> list[dict[str, Any]]:
    """在探针套接字上收回执，直到静默窗口或最长等待。返回按到达顺序的回执记录。"""
    receipts: list[dict[str, Any]] = []
    start = time.monotonic()
    deadline = start + max_s
    last_recv = start
    probe.setblocking(False)
    while time.monotonic() < deadline:
        now = time.monotonic()
        timeout = min(0.05, deadline - now)
        try:
            ready, _, _ = select.select([probe], [], [], timeout)
        except OSError:
            break
        if not ready:
            if time.monotonic() - last_recv >= quiet_s:
                break
            continue
        try:
            data, _anc, _flags, peer = probe.recvmsg(65_536, 256)
        except BlockingIOError:
            continue
        except OSError:
            break
        last_recv = time.monotonic()
        if len(data) < RECEIPT_HEADER.size:
            continue
        recv_run, seq, magic, echo_raw = RECEIPT_HEADER.unpack_from(data)
        if magic != RECEIPT_MAGIC or recv_run != run_id:
            continue
        echo_address = socket.inet_ntoa(echo_raw)
        receipts.append(
            {
                "seq": seq,
                "source_ip": peer[0],
                "source_port": peer[1],
                "source": f"{peer[0]}:{peer[1]}",
                "echo_address": echo_address,
            }
        )
    return receipts


def _build_checks(phases: list[dict[str, Any]], disabled_id: str) -> list[dict[str, Any]]:
    checks: list[dict[str, Any]] = []

    def add(cid: str, name: str, ok: bool, detail: str) -> None:
        checks.append({"id": cid, "name": name, "ok": bool(ok), "detail": detail})

    by_id = {p["id"]: p for p in phases}
    p1, p2, p3 = by_id[PHASE_BOTH], by_id[PHASE_DISABLE], by_id[PHASE_RESTORE]
    disabled = ENTRY_BY_ID[disabled_id]
    enabled = ENTRY_BY_ID["A" if disabled_id == "B" else "B"]

    # 1) 同号双发：每个阶段两个入口的发送序号块完全相同、数量相同。
    same_ok = True
    same_details = []
    for p in phases:
        seq_sets = [e["sent_seq"] for e in p["entries"]]
        counts = [e["sent_count"] for e in p["entries"]]
        ok = seq_sets[0] == seq_sets[1] and counts[0] == counts[1] and counts[0] == len(p["sent_seq"])
        same_ok &= ok
        same_details.append(f"{p['name']}：两处同发序号 {p['sent_seq'][0] if p['sent_seq'] else '—'}..{p['sent_seq'][-1] if p['sent_seq'] else '—'}（各 {counts[0]} 包）")
    add(
        "same_number_dual_send",
        "探针同一套接字向两处发送同号包",
        same_ok,
        "；".join(same_details) + "。两个目的地址分别是 127.0.0.1 与 127.0.0.2。",
    )

    def entry_of(phase: dict[str, Any], eid: str) -> dict[str, Any]:
        return next(e for e in phase["entries"] if e["id"] == eid)

    # 2) 阶段一：双地址都完整记账，回执源地址分别等于各自目的地址。
    e1a, e1b = entry_of(p1, ENTRY_A.id), entry_of(p1, ENTRY_B.id)
    p1_ok = (
        e1a["received_seq"] == p1["sent_seq"]
        and e1b["received_seq"] == p1["sent_seq"]
        and e1a["receipt_count_probe"] == len(p1["sent_seq"])
        and e1b["receipt_count_probe"] == len(p1["sent_seq"])
        and e1a["receipt_source_ips"] == [ENTRY_A.address]
        and e1b["receipt_source_ips"] == [ENTRY_B.address]
    )
    add(
        "phase1_both_enabled",
        "阶段一：两个入口均实收全部同号包并从各自地址回执",
        p1_ok,
        f"入口 A 实收 {e1a['received_count']} 序号、探针见回执源 {e1a['receipt_sources']}；"
        f"入口 B 实收 {e1b['received_count']} 序号、探针见回执源 {e1b['receipt_sources']}。",
    )

    # 3) 阶段二：只有选中入口停止记账与回执，且它的包确实到达并被丢弃计数。
    e2d = entry_of(p2, disabled.id)
    e2e = entry_of(p2, enabled.id)
    p2_ok = (
        e2d["received_seq"] == []
        and e2d["receipt_count_probe"] == 0
        and e2d["receipt_sources"] == []
        and e2d["discarded_while_disabled"] == len(p2["sent_seq"])
        and e2e["received_seq"] == p2["sent_seq"]
        and e2e["receipt_count_probe"] == len(p2["sent_seq"])
        and e2e["receipt_source_ips"] == [enabled.address]
    )
    add(
        "phase2_selected_stopped",
        f"阶段二：仅{disabled.name}（{disabled.address}）停用记账与回执",
        p2_ok,
        f"停用入口 {disabled.address}：实收序号 {e2d['received_seq'] or '无'}，探针收到回执 {e2d['receipt_count_probe']} 条，"
        f"采集端读取后丢弃 {e2d['discarded_while_disabled']} 包（证明报文到达但按入口开关丢弃）；"
        f"另一入口 {enabled.address} 实收 {e2e['received_count']} 包、回执源 {e2e['receipt_sources']} 正常。",
    )

    # 4) 阶段三：恢复入口只收新阶段序号，且与停用阶段序号无交集（不补记）。
    e3d = entry_of(p3, disabled.id)
    e3e = entry_of(p3, enabled.id)
    phase2_set = set(p2["sent_seq"])
    phase3_set = set(p3["sent_seq"])
    p3_received_set = set(e3d["received_seq"])
    no_backfill = p3_received_set.isdisjoint(phase2_set)
    p3_ok = (
        e3d["received_seq"] == p3["sent_seq"]
        and e3d["receipt_count_probe"] == len(p3["sent_seq"])
        and e3d["receipt_source_ips"] == [disabled.address]
        and e3e["received_seq"] == p3["sent_seq"]
        and e3e["receipt_source_ips"] == [enabled.address]
        and no_backfill
    )
    add(
        "phase3_restore_new_only",
        f"阶段三：{disabled.name}恢复后只接新包，停用期序号不补记",
        p3_ok,
        f"恢复后 {disabled.address} 实收序号 {e3d['received_seq'][0]}..{e3d['received_seq'][-1] if e3d['received_seq'] else '—'}（共 {e3d['received_count']}）；"
        f"与阶段二序号块 {sorted(phase2_set)[0]}..{sorted(phase2_set)[-1]} 的交集为 "
        f"{sorted(p3_received_set & phase2_set) or '空'}；阶段二未收到任何迟到回执。",
    )

    # 5) 全局：探针看到的每条回执源地址都与该入口的实际目的地址一致。
    attr_bad: list[str] = []
    total_receipts = 0
    for p in phases:
        for e in p["entries"]:
            total_receipts += e["receipt_count_probe"]
            expected_ip = ENTRY_BY_ID[e["id"]].address
            for rc in e["receipts"]:
                if rc["source_ip"] != expected_ip or rc["echo_address"] != expected_ip:
                    attr_bad.append(f"{p['id']}/{e['id']} seq={rc['seq']} src={rc['source']} echo={rc['echo_address']}")
    add(
        "receipt_source_matches_destination",
        "回执源地址等于报文实际到达的目的地址",
        not attr_bad,
        (
            f"探针共收到 {total_receipts} 条回执，全部从对应入口地址发出"
            f"（A={ENTRY_A_ADDRESS}，B={ENTRY_B_ADDRESS}，端口 {phases[0]['collector_port']}）。"
            if not attr_bad
            else "发现源地址/回显不一致：" + "；".join(attr_bad[:10])
        ),
    )

    # 6) 跨阶段汇总：被停用入口的全部实收序号 = 阶段一 ∪ 阶段三，绝不含阶段二。
    disabled_all_received = set(e1a["received_seq"] if disabled_id == "A" else e1b["received_seq"])
    disabled_all_received |= set(e3d["received_seq"])
    expected_union = set(p1["sent_seq"]) | set(p3["sent_seq"])
    leak = disabled_all_received & phase2_set
    add(
        "no_backfill_across_phases",
        "停用期间的包在恢复后没有被补记或补发回执",
        disabled_all_received == expected_union and not leak,
        f"{disabled.name} 三阶段累计实收 {len(disabled_all_received)} 个序号，"
        f"恰好等于启用两阶段序号并集（{len(expected_union)} 个）；阶段二序号块中被补记的序号：{sorted(leak) or '无'}。",
    )
    return checks


def run_dual_demo(cfg: DualDemoConfig | None = None) -> dict[str, Any]:
    """顺序执行三阶段双地址实测，返回可直接 JSON 序列化的完整报告。"""
    cfg = (cfg or DualDemoConfig()).validate()
    disabled_id = cfg.disabled_id
    interval_s = cfg.send_interval_ms / 1000.0
    quiet_s = cfg.receipt_quiet_ms / 1000.0
    settle_s = cfg.settle_timeout_ms / 1000.0
    n = cfg.packets_per_phase

    with _RUN_LOCK:
        run_id = random.getrandbits(64)
        phases_out: list[dict[str, Any]] = []
        collector = DualCollector(cfg.port).start(run_id)
        probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        send_errors: list[str] = []
        try:
            seq_cursor = 0
            for phase_id in PHASE_ORDER:
                meta = PHASE_META[phase_id]
                phase_disabled = disabled_id if phase_id == PHASE_DISABLE else None
                seqs = list(range(seq_cursor + 1, seq_cursor + n + 1))
                seq_cursor += n

                collector.begin_phase(phase_id, phase_disabled, n)

                # 探针：同一个套接字，每个序号向两个地址各发一个同号包。
                for seq in seqs:
                    packet = build_telemetry(run_id, seq, cfg.payload_bytes)
                    for entry in ENTRIES:
                        try:
                            probe.sendto(packet, (entry.address, collector.port or cfg.port))
                        except OSError as exc:
                            if len(send_errors) < 10:
                                send_errors.append(f"{phase_id} seq={seq} -> {entry.address}: {exc}")
                    if interval_s:
                        time.sleep(interval_s)

                settled = collector.wait_settled(phase_id, settle_s)
                receipts = _drain_probe_receipts(
                    probe, run_id, quiet_s=quiet_s, max_s=max(1.0, settle_s)
                )
                snap = collector.snapshot(phase_id)

                receipts_by_entry: dict[str, list[dict[str, Any]]] = {e.id: [] for e in ENTRIES}
                for rc in receipts:
                    entry = ENTRY_BY_ADDRESS.get(rc["source_ip"])
                    if entry is not None:
                        receipts_by_entry[entry.id].append(rc)

                entries_out: list[dict[str, Any]] = []
                for entry in ENTRIES:
                    acc = snap["accounts"][entry.id]
                    probe_receipts = receipts_by_entry[entry.id]
                    source_ips = sorted({rc["source_ip"] for rc in probe_receipts})
                    sources = sorted({rc["source"] for rc in probe_receipts})
                    collector_sources = sorted(
                        {
                            f"{r['source_address']}:{r['source_port']}"
                            for r in acc["receipts_sent"]
                            if r.get("ok")
                        }
                    )
                    receipt_errors = [
                        r["error"] for r in acc["receipts_sent"] if not r.get("ok") and r.get("error")
                    ]
                    entries_out.append(
                        {
                            "id": entry.id,
                            "name": entry.name,
                            "address": entry.address,
                            "note": entry.note,
                            "enabled": phase_disabled != entry.id,
                            "sent_count": n,
                            "sent_seq": list(seqs),
                            "received_seq": acc["received_seq"],
                            "received_count": len(acc["received_seq"]),
                            "discarded_while_disabled": acc["discarded_while_disabled"],
                            "malformed": acc["malformed"],
                            "receipt_count_probe": len(probe_receipts),
                            "receipt_sources": sources,
                            "receipt_source_ips": source_ips,
                            "receipts": probe_receipts,
                            "collector_receipt_sources": collector_sources,
                            "receipt_send_errors": receipt_errors,
                        }
                    )

                phases_out.append(
                    {
                        "id": phase_id,
                        "name": meta["name"],
                        "description": meta["description"],
                        "disabled_entry": phase_disabled,
                        "disabled_entry_name": ENTRY_BY_ID[phase_disabled].name if phase_disabled else None,
                        "sent_seq": seqs,
                        "collector_port": collector.port,
                        "settled": settled,
                        "processed_packets": snap["processed"],
                        "expected_packets": snap["expected_packets"],
                        "entries": entries_out,
                    }
                )
        finally:
            probe.close()
            collector.close()

    checks = _build_checks(phases_out, disabled_id)
    overall_ok = all(c["ok"] for c in checks)
    disabled_spec = ENTRY_BY_ID[disabled_id]
    if overall_ok:
        conclusion = (
            f"三阶段全部符合预期：同号包已从同一探针套接字双发至 127.0.0.1/127.0.0.2；"
            f"阶段二仅{disabled_spec.name}（{disabled_spec.address}）停止记账与回执，"
            f"其 {cfg.packets_per_phase} 个报文到达采集端后被丢弃；阶段三恢复后该入口"
            f"只收到新序号块，停用期间的包未补记、未补发回执；探针所见回执源地址与"
            f"各报文实际目的地址一一对应。"
        )
    else:
        failed = "；".join(c["name"] for c in checks if not c["ok"])
        conclusion = f"存在未通过项：{failed}"

    return {
        "run_id": run_id,
        "kind": "dual_address",
        "config": {
            "disabled_entry": disabled_id,
            "disabled_address": disabled_spec.address,
            "packets_per_phase": n,
            "send_interval_ms": cfg.send_interval_ms,
            "receipt_quiet_ms": cfg.receipt_quiet_ms,
            "port": cfg.port,
            "actual_port": phases_out[0]["collector_port"] if phases_out else cfg.port,
            "payload_bytes": cfg.payload_bytes,
        },
        "topology": {
            "probe_socket": "探针使用同一个 UDP 套接字完成两处发送与全部回执接收",
            "collector_bind": f"0.0.0.0:{cfg.port}（单套接字 + IP_PKTINFO）",
            "entries": [
                {"id": e.id, "name": e.name, "address": e.address} for e in ENTRIES
            ],
            "reply_mechanism": "recvmsg 取 IP_PKTINFO 实际目的地址；sendmsg 带 IP_PKTINFO 从该地址发回执",
        },
        "phases": phases_out,
        "checks": checks,
        "overall_ok": overall_ok,
        "conclusion": conclusion,
        "send_errors": send_errors,
    }


def main() -> None:
    """命令行入口：python dual_link.py [config.json]，打印完整 JSON 报告。"""
    import json
    import sys

    cfg = DualDemoConfig()
    if len(sys.argv) > 1:
        with open(sys.argv[1], "r", encoding="utf-8") as fh:
            cfg = DualDemoConfig(**json.load(fh))
    report = run_dual_demo(cfg)
    print(json.dumps(report, ensure_ascii=False, indent=2))
    if not report["overall_ok"]:
        sys.exit(1)


if __name__ == "__main__":
    main()

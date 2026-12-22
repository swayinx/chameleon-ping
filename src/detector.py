"""Defensive detector: intra-packet Shannon entropy, KL-divergence, and partitioned vertical entropy."""

from __future__ import annotations

from collections import Counter, deque
from dataclasses import dataclass
import math
import struct
import sys
import time

from src.protocol import PAYLOAD_LEN

STATIC_START = 16
STATIC_END = 48  # Exclusive -> offsets 16..47 (32 columns)
STATIC_COLS = STATIC_END - STATIC_START
TV_USEC_START = 8
TV_USEC_END = 16


@dataclass(frozen=True)
class PacketAnalysis:
    """Statistical evaluation of a single ICMP Echo payload within its flow window."""

    flow: tuple[str, str, int]
    packet_count: int
    h_intra: float
    h_vert_static: float
    tv_usec_ok: bool
    intra_alert: bool
    vert_alert: bool
    hybrid_alert: bool
    proc_us: float

    @property
    def verdict_label(self) -> str:
        if self.vert_alert:
            return "ALERTA_VERT"
        if self.hybrid_alert:
            return "ALERTA_HIBRIDO"
        if self.intra_alert:
            return "ALERTA_INTRA"
        return "NORMAL"


def shannon_entropy(data: bytes) -> float:
    """Compute Shannon entropy in bits/byte over a byte sequence."""
    n = len(data)
    if n <= 1:
        return 0.0
    counts = Counter(data)
    entropy = 0.0
    for count in counts.values():
        p = count / n
        entropy -= p * math.log2(p)
    return entropy


def build_reference_distribution(payloads: list[bytes]) -> dict[int, float]:
    """Compute empirical byte frequencies over a list of baseline 56 B payloads."""
    counts: Counter[int] = Counter()
    total = 0
    for p in payloads:
        counts.update(p)
        total += len(p)
    if total == 0:
        return {}
    return {byte_val: count / total for byte_val, count in counts.items()}


def kl_divergence(sample: bytes, ref_probs: dict[int, float], alpha: float = 1e-6) -> float:
    """Compute smoothed KL divergence D_KL(P_sample || Q_ref) in bits over 256 byte values."""
    if not sample:
        return 0.0
    n = len(sample)
    counts = Counter(sample)
    q_denom = sum(ref_probs.get(b, 0.0) + alpha for b in range(256))
    p_denom = 1.0 + 256.0 * alpha
    div = 0.0
    for b in range(256):
        p = ((counts.get(b, 0) / n) + alpha) / p_denom
        q = (ref_probs.get(b, 0.0) + alpha) / q_denom
        div += p * math.log2(p / q)
    return div


def check_tv_usec_invariant(payload56: bytes) -> bool:
    """Verify 64-bit little-endian Linux iputils-ping tv_usec bounds (bytes 11..15 == 0x00)."""
    if len(payload56) != PAYLOAD_LEN:
        return False
    if payload56[11:16] != b"\x00\x00\x00\x00\x00":
        return False
    usec = struct.unpack("<Q", payload56[TV_USEC_START:TV_USEC_END])[0]
    return 0 <= usec < 1_000_000


def make_native_linux_ping_payload(
    tv_sec: int,
    tv_usec: int,
    pattern: bytes | None = None,
) -> bytes:
    """Construct an exact 56-byte Linux 64-bit little-endian iputils-ping payload."""
    if not (0 <= tv_usec < 1_000_000):
        raise ValueError("tv_usec debe estar en [0, 999999].")
    header16 = struct.pack("<QQ", tv_sec, tv_usec)
    if pattern:
        pad = (pattern * (40 // len(pattern) + 1))[:40]
    else:
        pad = bytes(range(0x10, 0x38))
    return header16 + pad


def vertical_positional_entropy(window_slices: deque[bytes] | list[bytes]) -> float:
    """Compute mean vertical Shannon entropy across the 32 static columns (offsets 16..47)."""
    if len(window_slices) < 2:
        return 0.0
    total = 0.0
    for col in range(STATIC_COLS):
        col_bytes = bytes(pkt[col] for pkt in window_slices)
        total += shannon_entropy(col_bytes)
    return total / STATIC_COLS


class PositionalEntropyDetector:
    """Asymmetric partitioned ICMP detector with 0% false positives on Linux iputils-ping."""

    def __init__(
        self,
        *,
        window_size: int = 5,
        min_window_for_alert: int | None = None,
        vert_threshold_bits: float = 0.50,
        intra_low: float = 4.60,
        intra_high: float = 5.35,
    ) -> None:
        if window_size < 1:
            raise ValueError("window_size debe ser >= 1.")
        self.window_size = window_size
        self.min_window_for_alert = window_size if min_window_for_alert is None else min_window_for_alert
        self.vert_threshold_bits = vert_threshold_bits
        self.intra_low = intra_low
        self.intra_high = intra_high
        self._windows: dict[tuple[str, str, int], deque[bytes]] = {}
        self._counts: dict[tuple[str, str, int], int] = {}
        self._latest: dict[tuple[str, str, int], PacketAnalysis] = {}

    def reset(self) -> None:
        """Clear tracked flows."""
        self._windows.clear()
        self._counts.clear()
        self._latest.clear()

    def observe(self, src_ip: str, dst_ip: str, icmp_id: int, payload56: bytes) -> PacketAnalysis:
        """Analyze one 56-byte ICMP Echo payload and update sliding window state."""
        t0 = time.perf_counter_ns()
        flow = (src_ip, dst_ip, icmp_id & 0xFFFF)
        win = self._windows.get(flow)
        if win is None:
            win = deque(maxlen=self.window_size)
            self._windows[flow] = win

        win.append(payload56[STATIC_START:STATIC_END])
        pkt_count = self._counts.get(flow, 0) + 1
        self._counts[flow] = pkt_count

        h_intra = shannon_entropy(payload56)
        tv_usec_ok = check_tv_usec_invariant(payload56)
        h_vert = vertical_positional_entropy(win)

        intra_alert = not (self.intra_low <= h_intra <= self.intra_high)
        vert_alert = (
            self.min_window_for_alert >= 2
            and len(win) >= self.min_window_for_alert
            and h_vert > self.vert_threshold_bits
        )
        hybrid_alert = (not tv_usec_ok) or (len(win) >= 2 and h_vert > self.vert_threshold_bits)
        proc_us = (time.perf_counter_ns() - t0) / 1000.0

        analysis = PacketAnalysis(
            flow=flow,
            packet_count=pkt_count,
            h_intra=h_intra,
            h_vert_static=h_vert,
            tv_usec_ok=tv_usec_ok,
            intra_alert=intra_alert,
            vert_alert=vert_alert,
            hybrid_alert=hybrid_alert,
            proc_us=proc_us,
        )
        self._latest[flow] = analysis
        return analysis

    def estimated_flow_memory_bytes(self) -> int:
        """Estimate steady-state RAM footprint (bytes) of the window buffer for a single flow."""
        sample_deque = deque([b"\x00" * STATIC_COLS for _ in range(self.window_size)], maxlen=self.window_size)
        return sys.getsizeof(sample_deque) + sum(sys.getsizeof(x) for x in sample_deque)

    def snapshot_flows(self) -> list[PacketAnalysis]:
        """Return the latest PacketAnalysis per tracked flow."""
        return list(self._latest.values())

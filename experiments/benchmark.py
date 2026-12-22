#!/usr/bin/env python3
"""Reproducible experimental benchmarks and IEEE PDF figure generator for Chameleon-Ping."""

from __future__ import annotations

import json
import os
import random
import shutil
import struct
import sys
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

from src.detector import (
    PositionalEntropyDetector,
    build_reference_distribution,
    kl_divergence,
    make_native_linux_ping_payload,
    shannon_entropy,
    vertical_positional_entropy,
)
from src.protocol import (
    ACTION_OPEN_TCP,
    STATIC_TAIL,
    build_aad,
    build_icmp_packet,
    build_nonce,
    derive_keys,
    encode_heartbeat,
    encode_sba_burst,
)

SEED = 20261123
FIG_DIR = REPO_ROOT / "experiments" / "figures"
RESULTS_PATH = REPO_ROOT / "experiments" / "results.json"
_EXPORT_FIG_DIR_RAW = os.environ.get("CHAMELEON_EXPORT_FIG_DIR")
EXPORT_FIG_DIR = Path(_EXPORT_FIG_DIR_RAW) if _EXPORT_FIG_DIR_RAW else None


def _configure_matplotlib() -> None:
    plt.rcParams.update(
        {
            "font.family": "serif",
            "font.size": 8,
            "axes.titlesize": 8.5,
            "axes.labelsize": 8,
            "xtick.labelsize": 7,
            "ytick.labelsize": 7,
            "legend.fontsize": 6.8,
            "figure.figsize": (3.45, 1.95),
            "axes.grid": True,
            "grid.alpha": 0.25,
            "grid.linestyle": "--",
        }
    )


def _gaussian_kde(samples: np.ndarray, grid: np.ndarray, bandwidth: float = 0.045) -> np.ndarray:
    diffs = (grid[:, None] - samples[None, :]) / bandwidth
    vals = np.exp(-0.5 * diffs * diffs) / (bandwidth * np.sqrt(2.0 * np.pi))
    return vals.mean(axis=1)


def _make_base16_payload(keys, tv_sec: int, icmp_id: int, icmp_seq: int) -> bytes:
    """Simulated nibble-encoded 40 B payload (4 B payload + 16 B Poly1305 = 20 B -> 40 hex nibbles in 0x10..0x1f)."""
    nonce = build_nonce(tv_sec, icmp_id, icmp_seq)
    aad = build_aad(8, 0, icmp_id, icmp_seq, tv_sec, STATIC_TAIL)
    ct = ChaCha20Poly1305(keys.aead_key).encrypt(nonce, os.urandom(4), aad)  # 20 B
    shaped = bytearray(40)
    for idx, b in enumerate(ct):
        shaped[2 * idx] = 0x10 + ((b >> 4) & 0x0F)
        shaped[2 * idx + 1] = 0x10 + (b & 0x0F)
    return struct.pack("<Q", tv_sec) + bytes(shaped) + STATIC_TAIL


def _make_raw_chacha_payload(keys, tv_sec: int, icmp_id: int, icmp_seq: int) -> bytes:
    """Unshaped ChaCha20-Poly1305 filling the 40 B Chameleon zone (24 B plaintext + 16 B tag)."""
    nonce = build_nonce(tv_sec, icmp_id, icmp_seq)
    aad = build_aad(8, 0, icmp_id, icmp_seq, tv_sec, STATIC_TAIL)
    ct = ChaCha20Poly1305(keys.aead_key).encrypt(nonce, os.urandom(24), aad)  # 40 B
    return struct.pack("<Q", tv_sec) + ct + STATIC_TAIL


def run_experiment_1(rng: random.Random, keys, n_samples: int = 1000) -> tuple[dict, dict[str, np.ndarray]]:
    base_ts = 1795100000
    linux_payloads: list[bytes] = []
    raw_payloads: list[bytes] = []
    base16_payloads: list[bytes] = []
    cham_payloads: list[bytes] = []

    for i in range(n_samples):
        ts = base_ts + i
        usec = rng.randint(0, 999_999)
        linux_payloads.append(make_native_linux_ping_payload(ts, usec))
        raw_payloads.append(_make_raw_chacha_payload(keys, ts, 0x1001, i + 1))
        base16_payloads.append(_make_base16_payload(keys, ts, 0x1002, i + 1))
        pt9 = encode_heartbeat(node_id=7, status_flags=0x01, monotonic_seq=i + 1, config_hash26=0x1A2B3C)
        _icmp, cham_p, _ = build_icmp_packet(keys, pt9, icmp_id=0x1003, icmp_seq=i + 1, tv_sec=ts)
        cham_payloads.append(cham_p)

    ref_probs = build_reference_distribution(linux_payloads)
    classes = {
        "linux_ping": linux_payloads,
        "chameleon_base32": cham_payloads,
        "base16": base16_payloads,
        "raw_chacha20": raw_payloads,
    }
    stats: dict[str, dict[str, float]] = {}
    arrays: dict[str, np.ndarray] = {}

    for name, plist in classes.items():
        hs = np.array([shannon_entropy(p) for p in plist], dtype=float)
        kls = np.array([kl_divergence(p, ref_probs) for p in plist], dtype=float)
        in_band = np.mean((hs >= 4.60) & (hs <= 5.35)) * 100.0
        arrays[name] = hs
        stats[name] = {
            "h_intra_mean": float(hs.mean()),
            "h_intra_std": float(hs.std()),
            "h_intra_min": float(hs.min()),
            "h_intra_max": float(hs.max()),
            "kl_mean_bits": float(kls.mean()),
            "kl_std_bits": float(kls.std()),
            "evasion_band_pct": float(in_band),
        }
    return stats, arrays


def run_experiment_2(rng: random.Random, keys, runs: int = 100) -> dict:
    windows = [1, 2, 3, 4, 5, 8, 10, 15, 20, 30]
    max_w = max(windows)
    base_ts = 1795200000

    linux_vals: dict[int, list[float]] = {w: [] for w in windows}
    hb_vals: dict[int, list[float]] = {w: [] for w in windows}
    sba_vals: dict[int, list[float]] = {w: [] for w in (1, 2, 3)}

    for r in range(runs):
        ts0 = base_ts + r * 100
        linux_seq = [make_native_linux_ping_payload(ts0 + i, rng.randint(0, 999_999))[16:48] for i in range(max_w)]
        hb_seq = []
        for i in range(max_w):
            pt = encode_heartbeat(node_id=7, status_flags=1, monotonic_seq=r * 100 + i + 1, config_hash26=0x123456)
            _icmp, p56, _ = build_icmp_packet(keys, pt, icmp_id=0x2000 + r, icmp_seq=i + 1, tv_sec=ts0 + i)
            hb_seq.append(p56[16:48])

        sba_frames, _bid, _ = encode_sba_burst(
            keys,
            client_id=1,
            action_code=ACTION_OPEN_TCP,
            target_port=22,
            open_ttl=60,
            authorize_ipv4="0.0.0.0",
            tv_sec_pkt1=ts0,
        )
        sba_seq = []
        for i, pt in enumerate(sba_frames):
            _icmp, p56, _ = build_icmp_packet(keys, pt, icmp_id=0x3000 + r, icmp_seq=i + 1, tv_sec=ts0 + i)
            sba_seq.append(p56[16:48])

        for w in windows:
            linux_vals[w].append(vertical_positional_entropy(linux_seq[:w]))
            hb_vals[w].append(vertical_positional_entropy(hb_seq[:w]))
        for w in (1, 2, 3):
            sba_vals[w].append(vertical_positional_entropy(sba_seq[:w]))

    return {
        "windows": windows,
        "linux_mean": [float(np.mean(linux_vals[w])) for w in windows],
        "linux_std": [float(np.std(linux_vals[w])) for w in windows],
        "hb_mean": [float(np.mean(hb_vals[w])) for w in windows],
        "hb_std": [float(np.std(hb_vals[w])) for w in windows],
        "sba_windows": [1, 2, 3],
        "sba_mean": [float(np.mean(sba_vals[w])) for w in (1, 2, 3)],
        "sba_std": [float(np.std(sba_vals[w])) for w in (1, 2, 3)],
    }


def run_experiment_3(rng: random.Random, keys, runs: int = 100) -> dict:
    session_lengths = [1, 2, 3, 4, 5, 10, 20]
    base_ts = 1795300000

    detectors = {
        "intra_only": lambda: PositionalEntropyDetector(window_size=5),
        "vert_w5": lambda: PositionalEntropyDetector(window_size=5, min_window_for_alert=5),
        "vert_w3": lambda: PositionalEntropyDetector(window_size=3, min_window_for_alert=3),
        "hybrid": lambda: PositionalEntropyDetector(window_size=5, min_window_for_alert=5),
    }

    tpr: dict[str, list[float]] = {k: [] for k in detectors}
    fpr: dict[str, list[float]] = {k: [] for k in detectors}

    for n_pkts in session_lengths:
        hits_cham = dict.fromkeys(detectors, 0)
        hits_linux = dict.fromkeys(detectors, 0)
        for r in range(runs):
            ts0 = base_ts + r * 50
            cham_session = []
            linux_session = []
            for i in range(n_pkts):
                pt = encode_heartbeat(node_id=3, status_flags=1, monotonic_seq=r * 50 + i + 1, config_hash26=0xABCDEF)
                _icmp, cp56, _ = build_icmp_packet(keys, pt, icmp_id=0x4000 + r, icmp_seq=i + 1, tv_sec=ts0 + i)
                cham_session.append(cp56)
                linux_session.append(make_native_linux_ping_payload(ts0 + i, rng.randint(0, 999_999)))

            for dname, factory in detectors.items():
                d_c = factory()
                d_l = factory()
                alert_c = False
                alert_l = False
                for p56 in cham_session:
                    a = d_c.observe("192.168.50.2", "192.168.50.1", 0x4000 + r, p56)
                    flag = (
                        a.intra_alert
                        if dname == "intra_only"
                        else (a.hybrid_alert if dname == "hybrid" else a.vert_alert)
                    )
                    if flag:
                        alert_c = True
                for p56 in linux_session:
                    a = d_l.observe("192.168.50.10", "192.168.50.1", 0x5000 + r, p56)
                    flag = (
                        a.intra_alert
                        if dname == "intra_only"
                        else (a.hybrid_alert if dname == "hybrid" else a.vert_alert)
                    )
                    if flag:
                        alert_l = True
                if alert_c:
                    hits_cham[dname] += 1
                if alert_l:
                    hits_linux[dname] += 1

        for dname in detectors:
            tpr[dname].append(hits_cham[dname] / runs * 100.0)
            fpr[dname].append(hits_linux[dname] / runs * 100.0)

    # CPU microbenchmark (10,000 packets on steady-state W=5 window)
    bench_det = PositionalEntropyDetector(window_size=5)
    sample_pkts = [
        build_icmp_packet(
            keys,
            encode_heartbeat(1, 0, i + 1, 0x1234),
            icmp_id=0x9001,
            icmp_seq=i + 1,
            tv_sec=base_ts + i,
        )[1]
        for i in range(50)
    ]
    latencies_us: list[float] = []
    for i in range(10_000):
        t0 = time.perf_counter_ns()
        bench_det.observe("192.168.50.2", "192.168.50.1", 0x9001, sample_pkts[i % 50])
        latencies_us.append((time.perf_counter_ns() - t0) / 1000.0)

    lat_arr = np.array(latencies_us)
    return {
        "session_lengths": session_lengths,
        "tpr": tpr,
        "fpr": fpr,
        "cpu_mean_us": float(lat_arr.mean()),
        "cpu_p95_us": float(np.percentile(lat_arr, 95)),
        "ram_per_flow_bytes": bench_det.estimated_flow_memory_bytes(),
    }


def _plot_fig1(arrays: dict[str, np.ndarray], stats: dict) -> None:
    grid = np.linspace(4.05, 5.90, 320)
    fig, ax = plt.subplots()
    ax.axvspan(4.60, 5.35, color="#d9ead3", alpha=0.7, label="Banda sin FP [4.60, 5.35]")

    specs = [
        ("linux_ping", "Linux iputils-ping (64b)", "#1f77b4", "-"),
        ("chameleon_base32", "Chameleon Base32 (0x10..0x2f)", "#2ca02c", "--"),
        ("base16", "Base16 (0x10..0x1f)", "#ff7f0e", ":"),
        ("raw_chacha20", "ChaCha20 crudo (sin shaping)", "#d62728", "-."),
    ]
    for key, label, color, ls in specs:
        kde = _gaussian_kde(arrays[key], grid, bandwidth=0.045)
        ax.plot(grid, kde, label=label, color=color, linestyle=ls, linewidth=1.5)

    ax.set_xlabel(r"Entropía intra-paquete $H_{\mathrm{intra}}$ sobre 56 B [bits/byte]")
    ax.set_ylabel("Densidad empírica")
    ax.set_xlim(4.1, 5.85)
    ax.legend(loc="upper left", frameon=True, framealpha=0.92)
    fig.tight_layout(pad=0.35)
    fig.savefig(FIG_DIR / "fig1_intra_entropy.pdf", bbox_inches="tight")
    plt.close(fig)


def _plot_fig2(exp2: dict) -> None:
    fig, ax = plt.subplots()
    ws = np.array(exp2["windows"], dtype=float)
    hb_m = np.array(exp2["hb_mean"], dtype=float)
    hb_s = np.array(exp2["hb_std"], dtype=float)
    ln_m = np.array(exp2["linux_mean"], dtype=float)
    sba_w = np.array(exp2["sba_windows"], dtype=float)
    sba_m = np.array(exp2["sba_mean"], dtype=float)

    ax.plot(ws, ln_m, "o-", color="#1f77b4", linewidth=1.5, markersize=3.5, label="iputils-ping real (0.000 b)")
    ax.plot(ws, hb_m, "s-", color="#d62728", linewidth=1.5, markersize=3.5, label="Chameleon Heartbeat")
    ax.fill_between(ws, np.clip(hb_m - hb_s, 0.0, None), hb_m + hb_s, color="#d62728", alpha=0.18)
    ax.plot(sba_w, sba_m, "^--", color="#ff7f0e", linewidth=1.4, markersize=4.2, label="Chameleon SBA (N=3)")

    ax.axhline(0.50, color="#444444", linestyle="--", linewidth=1.0, label=r"Umbral $\tau_H = 0.50$ bits")
    ax.axvline(3.0, color="#9467bd", linestyle=":", linewidth=1.2)
    ax.text(3.35, 3.65, "Fin SBA\n(N=3)", color="#9467bd", fontsize=6.8, fontweight="bold")

    ax.set_xlabel(r"Tamaño de ventana deslizante $W$ [paquetes]")
    ax.set_ylabel(r"$\bar{H}_{\mathrm{vert}}^{(16..47)}(W)$ [bits]")
    ax.set_xlim(1, 30)
    ax.set_ylim(-0.15, 4.7)
    ax.legend(loc="lower right", frameon=True, framealpha=0.92)
    fig.tight_layout(pad=0.35)
    fig.savefig(FIG_DIR / "fig2_vertical_entropy_window.pdf", bbox_inches="tight")
    plt.close(fig)


def _plot_fig3(exp3: dict) -> None:
    fig, ax = plt.subplots()
    ns = np.array(exp3["session_lengths"], dtype=float)
    series = [
        ("hybrid", "Híbrido (H_vert + tv_usec 11..15)", "#2ca02c", "D-"),
        ("vert_w3", "Solo H_vert (16..47, W=3)", "#ff7f0e", "^--"),
        ("vert_w5", "Solo H_vert (16..47, W=5)", "#1f77b4", "s-"),
        ("intra_only", "Solo H_intra (tipo Shon)", "#d62728", "o:"),
    ]
    for key, label, color, fmt in series:
        ax.plot(ns, exp3["tpr"][key], fmt, color=color, linewidth=1.45, markersize=3.8, label=label)

    ax.axvline(3.0, color="#9467bd", linestyle=":", linewidth=1.1)
    label_txt = (
        f"FPR(Híbrido)=0.0%\nCPU={exp3['cpu_mean_us']:.1f} μs/pkt\nRAM={exp3['ram_per_flow_bytes']} B/flujo"
    )
    ax.text(
        3.3,
        52.0,
        label_txt,
        fontsize=6.5,
        bbox={"boxstyle": "round,pad=0.25", "facecolor": "#f7f7f7", "edgecolor": "#cccccc"},
    )

    ax.set_xlabel("Longitud de sesión N [paquetes]")
    ax.set_ylabel("Tasa Verdaderos Positivos (TPR %)")
    ax.set_xscale("log")
    ax.set_xticks(exp3["session_lengths"])
    ax.get_xaxis().set_major_formatter(matplotlib.ticker.ScalarFormatter())
    ax.set_ylim(-4, 108)
    ax.legend(loc="center right", bbox_to_anchor=(0.99, 0.34), frameon=True, framealpha=0.92)
    fig.tight_layout(pad=0.35)
    fig.savefig(FIG_DIR / "fig3_tpr_and_cost.pdf", bbox_inches="tight")
    plt.close(fig)


def main() -> int:
    _configure_matplotlib()
    FIG_DIR.mkdir(parents=True, exist_ok=True)
    if EXPORT_FIG_DIR is not None:
        EXPORT_FIG_DIR.mkdir(parents=True, exist_ok=True)

    rng = random.Random(SEED)
    keys = derive_keys("chameleon-benchmark-unsa-2026")

    exp1_stats, exp1_arrays = run_experiment_1(rng, keys, n_samples=1000)
    exp2 = run_experiment_2(rng, keys, runs=100)
    exp3 = run_experiment_3(rng, keys, runs=100)

    _plot_fig1(exp1_arrays, exp1_stats)
    _plot_fig2(exp2)
    _plot_fig3(exp3)

    if EXPORT_FIG_DIR is not None:
        for pdf_file in FIG_DIR.glob("*.pdf"):
            shutil.copy2(pdf_file, EXPORT_FIG_DIR / pdf_file.name)

    results = {
        "seed": SEED,
        "experiment_1_intra": exp1_stats,
        "experiment_2_vertical_window": exp2,
        "experiment_3_tpr_and_cost": exp3,
    }
    RESULTS_PATH.write_text(json.dumps(results, indent=2), encoding="utf-8")
    print(f"Benchmarks completados -> {RESULTS_PATH}")
    if EXPORT_FIG_DIR is not None:
        print(f"Gráficas PDF copiadas a -> {EXPORT_FIG_DIR}")
    else:
        print(f"Gráficas PDF generadas en -> {FIG_DIR}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

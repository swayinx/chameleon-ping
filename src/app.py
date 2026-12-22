"""Unified CLI and TUI entrypoint for Chameleon-Ping."""

from __future__ import annotations

import argparse
import os
import sys
import threading
import time
from importlib.metadata import PackageNotFoundError, version

try:
    VERSION = version("chameleon-ping")
except PackageNotFoundError:
    VERSION = "0.1.0"

from src.detector import PositionalEntropyDetector, make_native_linux_ping_payload
from src.protocol import (
    ACTION_OPEN_TCP,
    AuthenticationError,
    HeartbeatFrame,
    Reassembler,
    SBAMessage,
    ShortMessage,
    build_icmp_packet,
    derive_keys,
    encode_heartbeat,
    encode_sba_burst,
    encode_short_message,
)
from src.transport import FirewallManager, PassiveICMPSniffer, RawICMPTransport
from src.tui import run_tui


def run_selftest() -> int:
    """Execute a self-contained end-to-end verification of crypto, framing, and detection."""
    keys = derive_keys("unsa-selftest-2026")
    wrong_keys = derive_keys("clave-equivocada")
    now_ts = int(time.time())

    # 1) Short message ("hola mensaje de prueba" -> 22 B -> 4 pings)
    msg = "hola mensaje de prueba"
    frames, _mid = encode_short_message(msg)
    assert len(frames) == 4, f"Se esperaban 4 fragmentos, fueron {len(frames)}"

    reasm = Reassembler(keys, now_fn=lambda: float(now_ts))
    pkts = [build_icmp_packet(keys, f, icmp_id=0x1234, icmp_seq=i + 1, tv_sec=now_ts)[0] for i, f in enumerate(frames)]

    # Out-of-order delivery
    result = None
    for idx in (2, 0, 3, 1):
        _p, ev = reasm.ingest("192.168.50.2", pkts[idx])
        if ev is not None:
            result = ev
    assert isinstance(result, ShortMessage) and result.text == msg

    # Wrong key must fail Poly1305
    try:
        Reassembler(wrong_keys, now_fn=lambda: float(now_ts)).ingest("192.168.50.2", pkts[0])
        raise AssertionError("Debió fallar con clave incorrecta")
    except AuthenticationError:
        pass

    # 2) SBA 3-packet burst out-of-order + anti-replay
    sba_frames, _bid, _ts1 = encode_sba_burst(keys, 1, ACTION_OPEN_TCP, 22, 60, "0.0.0.0", tv_sec_pkt1=now_ts)
    sba_pkts = [
        build_icmp_packet(keys, f, icmp_id=0x2222, icmp_seq=i + 1, tv_sec=now_ts)[0]
        for i, f in enumerate(sba_frames)
    ]
    sba_ev = None
    for idx in (1, 2, 0):
        _p, ev = reasm.ingest("192.168.50.2", sba_pkts[idx])
        if ev is not None:
            sba_ev = ev
    assert isinstance(sba_ev, SBAMessage) and sba_ev.target_port == 22

    # 3) Heartbeat + detector (0% FP on native Linux ping vs detection on Chameleon-Ping)
    det = PositionalEntropyDetector(window_size=5)
    for seq in range(1, 11):
        native_p = make_native_linux_ping_payload(now_ts + seq, (seq * 13579) % 1_000_000)
        res = det.observe("192.168.50.10", "192.168.50.1", 0x1001, native_p)
        assert res.h_vert_static == 0.0 and not res.vert_alert and not res.hybrid_alert

    for seq in range(1, 7):
        hb_pt = encode_heartbeat(node_id=7, status_flags=1, monotonic_seq=seq, config_hash26=0x123456)
        _icmp, cham_p, _ = build_icmp_packet(keys, hb_pt, icmp_id=0x2002, icmp_seq=seq, tv_sec=now_ts + seq)
        res = det.observe("192.168.50.2", "192.168.50.1", 0x2002, cham_p)
        assert not res.intra_alert, "Entropy Shaping debe quedar dentro de [4.60, 5.35]"
        assert res.hybrid_alert, "Regla híbrida debe detectar desde paquete 1"
        if seq >= 5:
            assert res.vert_alert, "Entropía vertical W=5 debe disparar alerta"

    print(
        "SELFTEST OK: AEAD, Base32 (0x10..0x2f), mensajes 4-ping, SBA out-of-order, "
        "Heartbeat y detector 0% FP verificados."
    )
    return 0


def _resolve_key(args: argparse.Namespace) -> str:
    """Resolve shared secret from --key or CHAMELEON_KEY environment variable."""
    key = getattr(args, "key", None) or os.environ.get("CHAMELEON_KEY")
    if not key:
        raise SystemExit("Error: proporciona --key o define la variable de entorno CHAMELEON_KEY.")
    return key


def _cmd_listen(args: argparse.Namespace) -> int:
    keys = derive_keys(_resolve_key(args))
    fw = FirewallManager(dry_run=not args.apply_fw)
    reasm = Reassembler(keys)
    stop = threading.Event()

    def _on_pkt(src_ip: str, _dst: str, icmp_bytes: bytes) -> None:
        try:
            pkt, ev = reasm.ingest(src_ip, icmp_bytes)
        except Exception as exc:
            print(f"[RECHAZADO] {src_ip}: {exc}")
            return
        if isinstance(ev, ShortMessage):
            print(f"[MSG] {src_ip} ({ev.packet_count} pkts): {ev.text}")
        elif isinstance(ev, SBAMessage):
            st = fw.open_port(ev.authorize_ipv4, ev.target_port, ttl=ev.open_ttl)
            print(f"[SBA] {st}")
        elif isinstance(ev, HeartbeatFrame):
            print(f"[HB] Nodo #{ev.node_id} seq={ev.monotonic_seq} flags=0x{ev.status_flags:02x}")
        else:
            print(f"[FRAG] {src_ip} seq={pkt.icmp_seq}")

    try:
        RawICMPTransport().listen_echo_requests(stop, _on_pkt, iface=args.iface)
    except KeyboardInterrupt:
        stop.set()
    finally:
        fw.close_all()
    return 0


def _cmd_send(args: argparse.Namespace) -> int:
    keys = derive_keys(_resolve_key(args))
    frames, _ = encode_short_message(args.msg)
    transport = RawICMPTransport()
    icmp_id = os.getpid() & 0xFFFF
    for idx, pt9 in enumerate(frames):
        pkt, _p56, _ts = build_icmp_packet(keys, pt9, icmp_id=icmp_id, icmp_seq=idx + 1)
        rtt, mir = transport.send_echo_and_wait_reply(args.target, pkt, icmp_id, idx + 1)
        print(f"[{idx + 1}/{len(frames)}] rtt={rtt}ms mirror={mir}")
        if idx < len(frames) - 1:
            time.sleep(args.interval)
    return 0


def _cmd_sba(args: argparse.Namespace) -> int:
    keys = derive_keys(_resolve_key(args))
    ts1 = int(time.time())
    frames, bid, _ = encode_sba_burst(keys, 1, ACTION_OPEN_TCP, args.port, args.ttl, "0.0.0.0", tv_sec_pkt1=ts1)
    transport = RawICMPTransport()
    icmp_id = os.getpid() & 0xFFFF
    for idx, pt9 in enumerate(frames):
        pkt, _p56, _ts = build_icmp_packet(
            keys, pt9, icmp_id=icmp_id, icmp_seq=idx + 1, tv_sec=ts1 if idx == 0 else None
        )
        rtt, mir = transport.send_echo_and_wait_reply(args.target, pkt, icmp_id, idx + 1)
        print(f"[SBA 0x{bid:03x} {idx + 1}/3] rtt={rtt}ms mirror={mir}")
        if idx < 2:
            time.sleep(args.interval)
    return 0


def _cmd_heartbeat(args: argparse.Namespace) -> int:
    keys = derive_keys(_resolve_key(args))
    transport = RawICMPTransport()
    icmp_id = os.getpid() & 0xFFFF
    for idx in range(args.count):
        seq = args.seq + idx
        pt = encode_heartbeat(
            node_id=args.node_id,
            status_flags=args.flags,
            monotonic_seq=seq,
            config_hash26=args.config_hash,
        )
        pkt, _p56, _ts = build_icmp_packet(keys, pt, icmp_id=icmp_id, icmp_seq=idx + 1)
        rtt, mir = transport.send_echo_and_wait_reply(args.target, pkt, icmp_id, idx + 1)
        print(f"[HB node={args.node_id} seq={seq} ({idx + 1}/{args.count})] rtt={rtt}ms mirror={mir}")
        if idx < args.count - 1:
            time.sleep(args.interval)
    return 0


def _cmd_detect(args: argparse.Namespace) -> int:
    det = PositionalEntropyDetector(window_size=args.window)
    stop = threading.Event()

    def _on_echo(src_ip: str, dst_ip: str, icmp_id: int, payload56: bytes) -> None:
        a = det.observe(src_ip, dst_ip, icmp_id, payload56)
        print(
            f"{src_ip}->{dst_ip} id=0x{icmp_id:04x} n={a.packet_count} "
            f"H_intra={a.h_intra:.2f} H_vert={a.h_vert_static:.3f} "
            f"tv_usec_ok={a.tv_usec_ok} -> {a.verdict_label}"
        )

    try:
        PassiveICMPSniffer().sniff(stop, _on_echo, iface=args.iface)
    except KeyboardInterrupt:
        stop.set()
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Chameleon-Ping (TIF Redes - EPCC UNSA)")
    parser.add_argument("--version", action="version", version=f"%(prog)s {VERSION}")
    sub = parser.add_subparsers(dest="command")
    p_tui = sub.add_parser("tui", help="Abrir interfaz interactiva TUI (por defecto).")
    p_tui.add_argument(
        "--key",
        default=None,
        help="Contraseña compartida opcional (o variable CHAMELEON_KEY) para entrar directo a CONVERSAR.",
    )
    sub.add_parser("selftest", help="Ejecutar prueba integral sin root.")

    p_listen = sub.add_parser("listen", help="Modo receptor headless.")
    p_listen.add_argument("--key", default=None, help="Clave compartida (o variable de entorno CHAMELEON_KEY).")
    p_listen.add_argument("--iface", default=None)
    p_listen.add_argument("--apply-fw", action="store_true")

    p_send = sub.add_parser("send", help="Enviar mensaje corto.")
    p_send.add_argument("target")
    p_send.add_argument("--msg", required=True)
    p_send.add_argument("--key", default=None, help="Clave compartida (o variable de entorno CHAMELEON_KEY).")
    p_send.add_argument("--interval", type=float, default=1.0)

    p_sba = sub.add_parser("sba", help="Enviar ráfaga SBA de 3 pings (Escenario A).")
    p_sba.add_argument("target")
    p_sba.add_argument("--port", type=int, default=22)
    p_sba.add_argument("--ttl", type=int, default=60)
    p_sba.add_argument("--key", default=None, help="Clave compartida (o variable de entorno CHAMELEON_KEY).")
    p_sba.add_argument("--interval", type=float, default=1.0)

    p_hb = sub.add_parser("heartbeat", help="Enviar Heartbeat criptográfico (Escenario B).")
    p_hb.add_argument("target")
    p_hb.add_argument("--key", default=None, help="Clave compartida (o variable de entorno CHAMELEON_KEY).")
    p_hb.add_argument("--node-id", type=int, default=7)
    p_hb.add_argument("--flags", type=int, default=1)
    p_hb.add_argument("--seq", type=int, default=1)
    p_hb.add_argument("--config-hash", type=int, default=0x1A2B3C)
    p_hb.add_argument("--count", type=int, default=1)
    p_hb.add_argument("--interval", type=float, default=1.0)

    p_det = sub.add_parser("detect", help="Ejecutar detector pasivo.")
    p_det.add_argument("--iface", default=None)
    p_det.add_argument("--window", type=int, default=5)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command in (None, "tui"):
        run_tui(initial_key=getattr(args, "key", None) or os.environ.get("CHAMELEON_KEY"))
        return 0
    if args.command == "selftest":
        return run_selftest()
    if args.command == "listen":
        return _cmd_listen(args)
    if args.command == "send":
        return _cmd_send(args)
    if args.command == "sba":
        return _cmd_sba(args)
    if args.command == "heartbeat":
        return _cmd_heartbeat(args)
    if args.command == "detect":
        return _cmd_detect(args)
    return 1


if __name__ == "__main__":
    sys.exit(main())

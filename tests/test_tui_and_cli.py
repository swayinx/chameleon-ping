"""Tests for the streamlined Chameleon-Ping TUI menus, peer detection, and CLI commands."""

from __future__ import annotations

from io import StringIO

import pytest
from rich.console import Console

from src.app import VERSION, _resolve_key, build_parser, main, run_selftest
from src.detector import PositionalEntropyDetector, make_native_linux_ping_payload
from src.protocol import build_icmp_packet, derive_keys, encode_heartbeat
from src.transport import InterfaceInfo
from src.tui import (
    _build_detector_view,
    _build_main_menu_options,
    _build_target_ip_options,
    _detect_suggested_peers,
    _parse_session_command,
    _show_header_banner,
    format_xray_panel,
)


def test_main_menu_has_only_tif_workflows_and_no_ethernet_or_locks() -> None:
    opts = _build_main_menu_options()
    values = [opt.value for opt in opts]
    assert values == ["chat", "watch", "exit"]

    joined = " ".join(f"{opt.label} {opt.description}" for opt in opts).lower()
    assert "ethernet" not in joined
    assert "vps" not in joined
    assert "192.168.50." not in joined


def test_detect_suggested_peers_supports_p2p_10_10_10_subnet() -> None:
    ifaces = [
        InterfaceInfo(name="eno1", state="UP", ipv4=("10.10.10.1/24",)),
        InterfaceInfo(name="wlo1", state="DOWN", ipv4=("192.168.1.50/24",)),
    ]
    peers = _detect_suggested_peers(ifaces)
    assert len(peers) == 1
    assert peers[0][0] == "10.10.10.2"
    assert "eno1" in peers[0][1]

    ifaces_b = [InterfaceInfo(name="eno1", state="UP", ipv4=("10.10.10.2/24",))]
    peers_b = _detect_suggested_peers(ifaces_b)
    assert peers_b[0][0] == "10.10.10.1"


def test_target_ip_options_clean_and_prioritize_last_ip_and_peer() -> None:
    ifaces = [InterfaceInfo(name="eno1", state="UP", ipv4=("10.10.10.1/24",))]
    opts = _build_target_ip_options(last_ip="10.10.10.99", ifaces=ifaces)
    values = [opt.value for opt in opts]
    assert values == ["10.10.10.99", "10.10.10.2", "127.0.0.1", "custom", "__back__"]
    assert "192.168.50.1" not in values
    assert "192.168.50.2" not in values


def test_header_banner_renders_clean_without_vps_or_nat_warnings() -> None:
    buf = StringIO()
    console = Console(file=buf, force_terminal=False, width=100)
    ifaces = [InterfaceInfo(name="eno1", state="UP", ipv4=("10.10.10.1/24",))]
    _show_header_banner(console, ifaces=ifaces)
    out = buf.getvalue()
    assert "CHAMELEON-PING" in out
    assert "eno1: 10.10.10.1/24" in out
    assert "VPS" not in out
    assert "NAT" not in out
    assert "CABLE ETHERNET" not in out


def test_cli_parser_supports_all_tif_subcommands() -> None:
    parser = build_parser()
    args_sba = parser.parse_args(["sba", "10.10.10.2", "--port", "22", "--key", "demo"])
    assert args_sba.command == "sba"
    assert args_sba.target == "10.10.10.2"
    assert args_sba.port == 22

    args_hb = parser.parse_args(["heartbeat", "10.10.10.2", "--key", "demo", "--count", "3"])
    assert args_hb.command == "heartbeat"
    assert args_hb.target == "10.10.10.2"
    assert args_hb.count == 3

    args_det = parser.parse_args(["detect", "--iface", "eno1", "--window", "5"])
    assert args_det.command == "detect"
    assert args_det.iface == "eno1"
    assert args_det.window == 5

    args_tui = parser.parse_args(["tui", "--key", "demo"])
    assert args_tui.command == "tui"
    assert args_tui.key == "demo"


def test_parse_session_command_variants() -> None:
    assert _parse_session_command("") == ("noop", None)
    assert _parse_session_command("hola mundo") == ("msg", "hola mundo")
    assert _parse_session_command("/salir") == ("exit", None)
    assert _parse_session_command("/fw") == ("fw", "toggle")
    assert _parse_session_command("/abrir") == ("sba", 22)
    assert _parse_session_command("/abrir 443") == ("sba", 443)
    assert _parse_session_command("/abrir 99999")[0] == "error"
    assert _parse_session_command("/abrir abc")[0] == "error"
    assert _parse_session_command("/latido") == ("heartbeat", 1)
    assert _parse_session_command("/latido 6") == ("heartbeat", 6)
    assert _parse_session_command("/latido 0")[0] == "error"
    assert _parse_session_command("/desconocido")[0] == "error"


def test_format_xray_panel_shows_entropy_band_verdict() -> None:
    payload56 = make_native_linux_ping_payload(1_700_000_000, 123456)
    buf_ok = StringIO()
    Console(file=buf_ok, force_terminal=False, width=100).print(
        format_xray_panel("Test X-Ray", payload56, "Footer", h_intra=4.95)
    )
    assert "dentro de banda Linux [4.60, 5.35]" in buf_ok.getvalue()

    buf_bad = StringIO()
    Console(file=buf_bad, force_terminal=False, width=100).print(
        format_xray_panel("Test X-Ray", payload56, "Footer", h_intra=7.80)
    )
    assert "fuera de banda [4.60, 5.35]" in buf_bad.getvalue()


def test_build_detector_view_summarizes_normal_and_alert_flows() -> None:
    det = PositionalEntropyDetector(window_size=5)
    det.observe("10.10.10.1", "10.10.10.2", 0x1111, make_native_linux_ping_payload(1_700_000_001, 100))

    keys = derive_keys("test-key")
    hb_pt = encode_heartbeat(node_id=7, status_flags=1, monotonic_seq=1, config_hash26=0x1A2B3C)
    _pkt, cham_p56, _ts = build_icmp_packet(keys, hb_pt, icmp_id=0x2222, icmp_seq=1)
    det.observe("10.10.10.1", "10.10.10.2", 0x2222, cham_p56)

    buf = StringIO()
    Console(file=buf, force_terminal=False, width=120).print(_build_detector_view(det))
    out = buf.getvalue()
    assert "Normales: 1" in out
    assert "Alertas: 1" in out
    assert "NORMAL" in out
    assert "ALERTA HIBRIDO" in out
    assert "[3] W=3" in out


def test_cli_selftest_passes() -> None:
    assert run_selftest() == 0


def test_cli_version_flag(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == 0
    captured = capsys.readouterr()
    assert VERSION in captured.out


def test_resolve_key_uses_env_and_cli_priority(monkeypatch: pytest.MonkeyPatch) -> None:
    parser = build_parser()
    monkeypatch.setenv("CHAMELEON_KEY", "env-secret")

    args_env = parser.parse_args(["listen"])
    assert _resolve_key(args_env) == "env-secret"

    args_cli = parser.parse_args(["listen", "--key", "cli-secret"])
    assert _resolve_key(args_cli) == "cli-secret"

    monkeypatch.delenv("CHAMELEON_KEY", raising=False)
    with pytest.raises(SystemExit, match="CHAMELEON_KEY"):
        _resolve_key(args_env)

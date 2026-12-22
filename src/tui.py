"""Interactive Rich TUI for Chameleon-Ping focused strictly on the TIF project workflows."""

from __future__ import annotations

import os
import select
import sys
import termios
import threading
import time
import tty
from collections import deque
from dataclasses import dataclass

from rich import box
from rich.console import Console, Group
from rich.live import Live
from rich.panel import Panel
from rich.prompt import IntPrompt, Prompt
from rich.style import Style
from rich.table import Table
from rich.text import Text

from src.detector import PositionalEntropyDetector, shannon_entropy
from src.protocol import (
    ACTION_OPEN_TCP,
    MAX_MESSAGE_BYTES,
    AuthenticationError,
    HeartbeatFrame,
    KeyBundle,
    ProtocolError,
    Reassembler,
    SBAMessage,
    ShortMessage,
    build_icmp_packet,
    derive_keys,
    encode_heartbeat,
    encode_sba_burst,
    encode_short_message,
)
from src.transport import FirewallManager, InterfaceInfo, LanHelper, PassiveICMPSniffer, RawICMPTransport


@dataclass(frozen=True)
class MenuOption:
    """Single option in an arrow-key and number-key Rich menu."""

    value: str
    label: str
    description: str


@dataclass
class _ChatEvent:
    ts: str
    direction: str  # "IN" | "OUT" | "SYS" | "ERR"
    summary: str
    payload56: bytes | None = None
    h_intra: float | None = None


def _read_key() -> str:
    """Read a single keypress via raw fd; drain unknown escape/focus sequences safely."""
    fd = sys.stdin.fileno()
    old = termios.tcgetattr(fd)
    try:
        tty.setcbreak(fd)
        ch = os.read(fd, 1)
        if ch == b"\x1b":
            ready, _, _ = select.select([fd], [], [], 0.15)
            if not ready:
                return "NOOP"
            seq = ch + os.read(fd, 16)
            while select.select([fd], [], [], 0.02)[0]:
                seq += os.read(fd, 16)
            if seq.startswith((b"\x1b[A", b"\x1bOA")):
                return "UP"
            if seq.startswith((b"\x1b[B", b"\x1bOB")):
                return "DOWN"
            return "NOOP"
        if ch in (b"\r", b"\n"):
            return "ENTER"
        if ch == b"\x03":
            raise KeyboardInterrupt
        if ch in (b"k", b"K", b"w", b"W"):
            return "UP"
        if ch in (b"j", b"J", b"s", b"S"):
            return "DOWN"
        if ch in (b"q", b"Q"):
            return "BACK"
        return ch.decode("utf-8", errors="ignore")
    finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, old)


def select_menu(
    console: Console,
    title: str,
    options: list[MenuOption],
    *,
    allow_back: bool = False,
) -> str | None:
    """Render an interactive Rich menu navigable with ↑/↓, 1-9, and Enter."""
    if not sys.stdin.isatty():
        for idx, opt in enumerate(options, start=1):
            console.print(f"  {idx}. {opt.label} — {opt.description}")
        chosen = IntPrompt.ask(title, default=1)
        idx = max(0, min(len(options) - 1, chosen - 1))
        return options[idx].value

    selected = 0
    n = len(options)

    def _render() -> Panel:
        body = Text()
        for num, opt in enumerate(options, start=1):
            is_sel = (num - 1) == selected
            if is_sel:
                body.append(
                    f" ▶ [{num}]  {opt.label:<38}  [Enter] \n",
                    style=Style(reverse=True, bold=True),
                )
                if opt.description:
                    body.append(f"    │   {opt.description}\n", style="bold")
            else:
                body.append(f"   [{num}]  {opt.label}\n", style="bold")
                if opt.description:
                    body.append(f"        {opt.description}\n", style="dim")
            if num < n:
                body.append("\n")

        hint = "\n  [↑/↓] Mover · [1-N / Enter] Elegir" + (" · [q] Volver" if allow_back else "")
        body.append(hint, style="dim")
        return Panel(
            body,
            title=Text(f" {title} ", style="bold reverse"),
            box=box.DOUBLE,
            border_style="bright_white",
            padding=(1, 1),
        )

    with Live(_render(), console=console, auto_refresh=False, transient=True) as live:
        while True:
            key = _read_key()
            if key == "UP":
                selected = (selected - 1) % n
                live.update(_render(), refresh=True)
            elif key == "DOWN":
                selected = (selected + 1) % n
                live.update(_render(), refresh=True)
            elif key == "ENTER":
                return options[selected].value
            elif key == "BACK" and allow_back:
                return None
            elif len(key) == 1 and "1" <= key <= "9":
                num_idx = int(key) - 1
                if num_idx < n:
                    return options[num_idx].value


def format_xray_panel(
    title: str,
    payload56: bytes,
    footer: str,
    border_style: str = "cyan",
    *,
    h_intra: float | None = None,
) -> Panel:
    """Render the 56-byte ICMP payload divided into its 3 color-coded regions."""
    ts_hex = " ".join(f"{b:02x}" for b in payload56[:8])
    z_head = " ".join(f"{b:02x}" for b in payload56[8:16])
    z_tail = " ".join(f"{b:02x}" for b in payload56[42:48])
    tail_hex = " ".join(f"{b:02x}" for b in payload56[48:56])
    tail_ascii = payload56[48:56].decode("ascii", errors="replace")

    body = Text()
    body.append("[0..7   tv_sec  (8B)] ", style="bold cyan")
    body.append(f"{ts_hex}  (timestamp UNIX real)\n", style="cyan")
    body.append("[8..47  Base32 (40B)] ", style="bold green")
    body.append(f"{z_head} ... {z_tail}  (alfabeto 0x10..0x2f)\n", style="green")
    body.append("[48..55 Cola    (8B)] ", style="bold yellow")
    body.append(f"{tail_hex}  ('{tail_ascii}' estilo Linux)\n", style="yellow")
    if h_intra is not None:
        if 4.60 <= h_intra <= 5.35:
            body.append(f"H_intra = {h_intra:.2f} b/B  ✓ dentro de banda Linux [4.60, 5.35]\n", style="bold green")
        else:
            body.append(f"H_intra = {h_intra:.2f} b/B  ✖ fuera de banda [4.60, 5.35]\n", style="bold red")
    body.append(footer, style="bold white")
    return Panel(body, title=Text(title, style="bold"), border_style=border_style)


def _detect_suggested_peers(ifaces: list[InterfaceInfo]) -> list[tuple[str, str]]:
    """Suggest direct P2P peer IPs based on active local interfaces (e.g. 10.10.10.1 <-> 10.10.10.2)."""
    peers: list[tuple[str, str]] = []
    seen: set[str] = set()
    for item in ifaces:
        if item.state != "UP":
            continue
        for cidr in item.ipv4:
            ip = cidr.split("/", 1)[0]
            parts = ip.split(".")
            if len(parts) != 4:
                continue
            prefix = ".".join(parts[:3])
            if parts[3] == "1" and prefix.startswith(("10.", "192.168.", "172.")):
                peer = f"{prefix}.2"
                if peer not in seen:
                    seen.add(peer)
                    peers.append((peer, f"Par directo en {item.name} (local {ip})"))
            elif parts[3] == "2" and prefix.startswith(("10.", "192.168.", "172.")):
                peer = f"{prefix}.1"
                if peer not in seen:
                    seen.add(peer)
                    peers.append((peer, f"Par directo en {item.name} (local {ip})"))
    return peers


def _show_header_banner(
    console: Console,
    ifaces: list[InterfaceInfo] | None = None,
    *,
    key_ready: bool = False,
) -> None:
    """Render a concise header with local active interfaces and privilege status."""
    iface_list = ifaces if ifaces is not None else LanHelper.list_interfaces()
    active_ips = [
        f"{item.name}: {', '.join(item.ipv4)}"
        for item in iface_list
        if item.state == "UP" and item.ipv4
    ]
    is_root = os.geteuid() == 0

    lines = Text()
    lines.append("CHAMELEON-PING", style="bold cyan")
    lines.append(" · TIF Redes y Comunicación (EPCC - UNSA)\n", style="white")
    lines.append("ChaCha20-Poly1305 + Base32 (0x10..0x2f) sobre ICMP 84 B\n\n", style="dim")

    lines.append("Red local: ", style="bold white")
    if active_ips:
        lines.append(" | ".join(active_ips) + "\n", style="bold green")
    else:
        lines.append("Sin interfaz IPv4 activa (puedes probar con 127.0.0.1)\n", style="yellow")

    lines.append("Permisos:  ", style="bold white")
    if is_root:
        lines.append("root OK (ICMP raw habilitado)", style="bold green")
    else:
        lines.append("sin sudo (ejecuta con `sudo` para enviar/capturar ICMP)", style="bold yellow")

    if key_ready:
        lines.append("  |  Clave: ", style="bold white")
        lines.append("activa", style="bold green")

    border = "green" if is_root else "yellow"
    console.print(Panel(lines, box=box.ROUNDED, border_style=border, padding=(0, 1)))


def _ensure_root_warning(console: Console) -> None:
    if os.geteuid() != 0:
        console.print(
            Panel(
                Text("No estás ejecutando como root (sudo). El envío/captura ICMP real requiere `sudo`."),
                title="Aviso de Privilegios",
                border_style="yellow",
            )
        )


def _build_target_ip_options(
    last_ip: str | None,
    ifaces: list[InterfaceInfo] | None = None,
) -> list[MenuOption]:
    """Build target IP menu options without hardcoded legacy Ethernet presets."""
    iface_list = ifaces if ifaces is not None else LanHelper.list_interfaces()
    opts: list[MenuOption] = []
    added: set[str] = set()

    if last_ip:
        opts.append(MenuOption(last_ip, f"Última IP usada ({last_ip})", "Reutilizar destino anterior"))
        added.add(last_ip)

    for peer_ip, desc in _detect_suggested_peers(iface_list):
        if peer_ip not in added:
            opts.append(MenuOption(peer_ip, f"Par directo detectado ({peer_ip})", desc))
            added.add(peer_ip)

    if "127.0.0.1" not in added:
        opts.append(MenuOption("127.0.0.1", "Localhost (127.0.0.1)", "Prueba rápida en esta misma PC"))
        added.add("127.0.0.1")

    opts.append(MenuOption("custom", "Escribir IP manualmente", "Ingresa la IP de la otra PC (ej. 10.10.10.2)"))
    opts.append(MenuOption("__back__", "Volver", "Regresar al menú principal"))
    return opts


def _pick_target_ip(console: Console, last_ip: str | None) -> str | None:
    opts = _build_target_ip_options(last_ip)
    chosen = select_menu(console, "¿A qué IP quieres enviar?", opts, allow_back=True)
    if not chosen or chosen == "__back__":
        return None
    if chosen == "custom":
        entered = Prompt.ask("Escribe la IP destino").strip()
        return entered or None
    return chosen


def _parse_session_command(raw: str) -> tuple[str, object]:
    """Parse user input in CONVERSAR into a structured (action, payload) tuple."""
    text = raw.strip()
    if not text:
        return ("noop", None)
    if text in ("/salir", "/exit", "/volver"):
        return ("exit", None)
    if text == "/fw":
        return ("fw", "toggle")
    if text == "/fw real":
        return ("fw", "real")
    if text == "/fw sim":
        return ("fw", "sim")
    if text == "/abrir" or text.startswith("/abrir "):
        parts = text.split()
        if len(parts) == 1:
            return ("sba", 22)
        if len(parts) == 2:
            try:
                port = int(parts[1])
            except ValueError:
                return ("error", "Uso: /abrir 22 (puerto 1..65535)")
            if 1 <= port <= 65535:
                return ("sba", port)
        return ("error", "Uso: /abrir 22 (puerto 1..65535)")
    if text == "/latido" or text.startswith("/latido "):
        parts = text.split()
        if len(parts) == 1:
            return ("heartbeat", 1)
        if len(parts) == 2:
            try:
                count = int(parts[1])
            except ValueError:
                return ("error", "Uso: /latido o /latido 5 (entre 1 y 20 pings)")
            if 1 <= count <= 20:
                return ("heartbeat", count)
        return ("error", "Uso: /latido o /latido 5 (entre 1 y 20 pings)")
    if text.startswith("/"):
        return ("error", "Comando desconocido. Usa /abrir [puerto], /latido [n] o /salir.")
    return ("msg", text)


def _mode_session(
    console: Console,
    keys: KeyBundle,
    last_ip: str | None,
) -> str | None:
    """Unified bidirectional session for Short Messages, SBA (3-pkt), and Heartbeat (1..N pkt)."""
    mode_title = "CONVERSAR (Emisor + Receptor en Vivo)"
    dst_ip = _pick_target_ip(console, last_ip)
    if not dst_ip:
        return last_ip

    if console.is_terminal:
        console.clear()
    console.rule(f"[bold cyan]{mode_title}[/bold cyan]")
    _ensure_root_warning(console)

    console.print(Text(f"Comprobando si {dst_ip} responde pings ICMP...", style="dim"))
    reachable, probe_rtt = LanHelper.probe_icmp_reachability(dst_ip)
    if reachable:
        rtt_s = f"{probe_rtt:.2f} ms" if probe_rtt is not None else "OK"
        probe_txt = f"ICMP OK ({rtt_s})"
    else:
        probe_txt = f"Sin respuesta ICMP de {dst_ip}"

    fw = FirewallManager(dry_run=True)
    reassembler = Reassembler(keys)
    transport = RawICMPTransport()
    stop_event = threading.Event()
    lock = threading.Lock()
    events: deque[_ChatEvent] = deque(maxlen=12)
    last_payload: dict[str, bytes | None] = {"bytes": None}
    last_h_intra: dict[str, float | None] = {"value": None}
    last_label: dict[str, str] = {"text": "Esperando primer paquete..."}
    counters = {"tx": 0, "rx": 0}
    sending_flag = {"busy": False}
    input_buf: list[str] = []

    def _add_event(
        direction: str,
        summary: str,
        payload56: bytes | None = None,
        h_intra: float | None = None,
    ) -> None:
        stamp = time.strftime("%H:%M:%S")
        with lock:
            events.append(_ChatEvent(stamp, direction, summary, payload56, h_intra))
            if payload56 is not None:
                last_payload["bytes"] = payload56
                last_h_intra["value"] = h_intra
                last_label["text"] = f"{direction} · {summary}"

    _add_event("SYS", f"Listo hacia {dst_ip} ({probe_txt}). Escribe un mensaje o usa /abrir 22, /latido [n], /salir.")

    def _rx_worker() -> None:
        def _on_pkt(src_ip: str, _dst: str, icmp_bytes: bytes) -> None:
            try:
                pkt, event = reassembler.ingest(src_ip, icmp_bytes)
            except AuthenticationError as exc:
                _add_event("ERR", f"Rechazado de {src_ip}: {exc}")
                return
            except ProtocolError:
                return
            except Exception as exc:
                _add_event("ERR", f"Error procesando paquete de {src_ip}: {exc}")
                return

            with lock:
                counters["rx"] += 1
            h_val = shannon_entropy(pkt.payload56)
            if isinstance(event, ShortMessage):
                _add_event(
                    "IN",
                    f"[{src_ip}] MENSAJE ({event.packet_count} pings): {event.text}",
                    pkt.payload56,
                    h_val,
                )
            elif isinstance(event, SBAMessage):
                st = fw.open_port(
                    event.authorize_ipv4,
                    event.target_port,
                    proto="tcp",
                    ttl=event.open_ttl,
                    on_close=lambda ip, port, pr: _add_event("SYS", f"Cerrado temporal {port}/{pr} para {ip}."),
                )
                _add_event(
                    "IN",
                    f"[{src_ip}] PUERTO {event.target_port}/tcp ABIERTO ({event.open_ttl}s) -> {st}",
                    pkt.payload56,
                    h_val,
                )
            elif isinstance(event, HeartbeatFrame):
                _add_event(
                    "IN",
                    f"[{src_ip}] LATIDO Nodo #{event.node_id} Seq={event.monotonic_seq} "
                    f"Hash=0x{event.config_hash26:07x}",
                    pkt.payload56,
                    h_val,
                )
            else:
                _add_event(
                    "IN",
                    f"[{src_ip}] Fragmento recibido (Seq={pkt.icmp_seq}, H_intra={h_val:.2f} b/B)",
                    pkt.payload56,
                    h_val,
                )

        try:
            transport.listen_echo_requests(stop_event, _on_pkt)
        except PermissionError:
            _add_event("ERR", "Sin permiso de raw socket: ejecuta con `sudo`.")
        except Exception as exc:
            _add_event("ERR", f"Receptor detenido: {exc}")

    icmp_id = os.getpid() & 0xFFFF
    seq_state = {"seq": 1, "hb": 1}

    def _send_frames_worker(label: str, frames: list[bytes], ts1: int | None = None) -> None:
        with lock:
            sending_flag["busy"] = True
        try:
            total = len(frames)
            for idx, pt9 in enumerate(frames):
                if stop_event.is_set():
                    break
                seq = seq_state["seq"] & 0xFFFF
                seq_state["seq"] += 1
                pkt_ts = ts1 if (ts1 is not None and idx == 0) else None
                icmp_pkt, p56, _ = build_icmp_packet(keys, pt9, icmp_id=icmp_id, icmp_seq=seq, tv_sec=pkt_ts)
                h_val = shannon_entropy(p56)
                rtt, mir = transport.send_echo_and_wait_reply(dst_ip, icmp_pkt, icmp_id, seq, timeout=2.0)
                with lock:
                    counters["tx"] += 1
                rtxt = (
                    f"Echo Reply {rtt:.1f}ms (mirror={'SI' if mir else 'NO'})"
                    if rtt is not None
                    else "Sin Echo Reply"
                )
                _add_event("OUT", f"[{idx + 1}/{total}] {label} -> {dst_ip} | H={h_val:.2f} b/B | {rtxt}", p56, h_val)
                if idx < total - 1:
                    time.sleep(1.0)
        except PermissionError:
            _add_event("ERR", "Permiso denegado enviando ICMP: ejecuta con `sudo`.")
        except Exception as exc:
            _add_event("ERR", f"Error enviando: {exc}")
        finally:
            with lock:
                sending_flag["busy"] = False

    def _handle_command(cmd_text: str) -> bool:
        nonlocal fw
        action, value = _parse_session_command(cmd_text)
        if action == "noop":
            return True
        if action == "exit":
            return False
        if action == "error":
            _add_event("ERR", str(value))
            return True
        if action == "fw":
            target_real = (not fw.dry_run) if value == "toggle" else (value == "real")
            fw.close_all()
            fw = FirewallManager(dry_run=not target_real)
            mode_txt = f"REAL ({fw.backend})" if target_real else "Simulación segura"
            _add_event("SYS", f"Firewall cambiado a modo {mode_txt}.")
            return True

        with lock:
            if sending_flag["busy"]:
                _add_event("SYS", "Espera a que termine el envío actual.")
                return True

        if action == "heartbeat":
            count = int(value)
            frames: list[bytes] = []
            start_hb = seq_state["hb"]
            for _ in range(count):
                hb_seq = seq_state["hb"]
                seq_state["hb"] += 1
                frames.append(
                    encode_heartbeat(node_id=7, status_flags=0x01, monotonic_seq=hb_seq, config_hash26=0x1A2B3C)
                )
            lbl = f"Heartbeat #{start_hb} (Escenario B)" if count == 1 else f"Heartbeat x{count} (desde #{start_hb})"
            threading.Thread(target=_send_frames_worker, args=(lbl, frames), daemon=True).start()
            return True

        if action == "sba":
            port = int(value)
            ts1 = int(time.time())
            frames, bid, _ = encode_sba_burst(keys, 1, ACTION_OPEN_TCP, port, 60, "0.0.0.0", tv_sec_pkt1=ts1)
            threading.Thread(
                target=_send_frames_worker,
                args=(f"Abrir puerto {port} (ID=0x{bid:03x})", frames, ts1),
                daemon=True,
            ).start()
            return True

        raw = str(value)
        try:
            frames, _mid = encode_short_message(raw)
        except ValueError as exc:
            _add_event("ERR", str(exc))
            return True
        threading.Thread(target=_send_frames_worker, args=(f'"{raw}"', frames), daemon=True).start()
        return True

    def _render_chat() -> Group:
        with lock:
            ev_copy = list(events)
            last_p56 = last_payload["bytes"]
            last_h = last_h_intra["value"]
            last_lbl = last_label["text"]
            tx = counters["tx"]
            rx = counters["rx"]
            is_busy = sending_flag["busy"]
            typed = "".join(input_buf)

        status_style = "green" if reachable else "yellow"
        fw_label = "Simulación" if fw.dry_run else fw.backend
        header = Panel(
            Text(
                f"Destino: {dst_ip} · {probe_txt} · TX: {tx} · RX: {rx} · FW: {fw_label}",
                style=f"bold {status_style}",
            ),
            title=mode_title,
            border_style="cyan",
        )

        hist = Text()
        for item in ev_copy:
            color = {"IN": "bold green", "OUT": "bold cyan", "SYS": "yellow", "ERR": "bold red"}.get(
                item.direction, "white"
            )
            tag = {"IN": "◀ RECIBIDO", "OUT": "▶ ENVIADO ", "SYS": "• INFO    ", "ERR": "✖ ERROR   "}[item.direction]
            hist.append(f"{item.ts} {tag} ", style=color)
            hist.append(f"{item.summary}\n", style="white" if item.direction != "IN" else "bold white")
        log_panel = Panel(hist, title="Actividad en Vivo", border_style="green")

        blocks = [header, log_panel]
        if last_p56 is not None:
            blocks.append(
                format_xray_panel(
                    f"Último paquete 84 B ({last_lbl})",
                    last_p56,
                    "Base32 0x10..0x2f + Tag Poly1305",
                    border_style="dim",
                    h_intra=last_h,
                )
            )

        busy_tag = " [ENVIANDO...]" if is_busy else ""
        bytes_used = len(typed.encode("utf-8"))
        pings_needed = 0 if bytes_used == 0 else (1 + bytes_used + 6) // 7
        limit_style = "bold red" if bytes_used >= MAX_MESSAGE_BYTES else ("yellow" if bytes_used >= 120 else "cyan")
        limit_title = (
            f"Límite alcanzado: {bytes_used}/{MAX_MESSAGE_BYTES} B · {pings_needed} pings"
            if bytes_used >= MAX_MESSAGE_BYTES
            else f"Longitud: {bytes_used}/{MAX_MESSAGE_BYTES} B · {pings_needed} pings"
        )
        prompt_panel = Panel(
            Text(f"Mensaje o comando{busy_tag}> {typed}▌", style="bold white"),
            title=Text(limit_title, style=limit_style),
            subtitle="Enter: Mensaje · /abrir [puerto]: SBA (3 pings) · /latido [n]: Heartbeat · /salir: Menú",
            border_style="magenta",
        )
        blocks.append(prompt_panel)
        return Group(*blocks)

    threading.Thread(target=_rx_worker, daemon=True).start()

    if not sys.stdin.isatty():
        stop_event.set()
        fw.close_all()
        return dst_ip

    fd = sys.stdin.fileno()
    old_term = termios.tcgetattr(fd)
    try:
        tty.setcbreak(fd)
        with Live(_render_chat(), console=console, refresh_per_second=6) as live:
            while not stop_event.is_set():
                ready, _, _ = select.select([fd], [], [], 0.15)
                if ready:
                    raw_bytes = os.read(fd, 64)
                    if b"\x03" in raw_bytes:  # Ctrl+C
                        break
                    # Ignore all terminal escape/focus/arrow sequences without closing the session
                    idx = 0
                    while idx < len(raw_bytes):
                        b = raw_bytes[idx]
                        if b == 0x1B:
                            while select.select([fd], [], [], 0.02)[0]:
                                os.read(fd, 32)
                            break
                        idx += 1
                    else:
                        text_chunk = raw_bytes.decode("utf-8", errors="ignore")
                        for ch in text_chunk:
                            if ch in ("\r", "\n"):
                                cmd = "".join(input_buf)
                                input_buf.clear()
                                if not _handle_command(cmd):
                                    stop_event.set()
                                    break
                            elif ch in ("\x7f", "\x08"):
                                if input_buf:
                                    input_buf.pop()
                            elif ch.isprintable() and len("".join(input_buf).encode("utf-8")) < MAX_MESSAGE_BYTES:
                                input_buf.append(ch)
                live.update(_render_chat())
    except KeyboardInterrupt:
        pass
    finally:
        stop_event.set()
        termios.tcsetattr(fd, termios.TCSADRAIN, old_term)
        fw.close_all()
    return dst_ip


def _build_detector_table(
    detector: PositionalEntropyDetector, *, iface: str | None, err_msg: str | None = None
) -> Table:
    flows = detector.snapshot_flows() if not err_msg else []
    n_alert = sum(1 for f in flows if f.vert_alert or f.hybrid_alert or f.intra_alert)
    n_ok = len(flows) - n_alert
    scope = iface or "todas"
    table = Table(
        title=f"Monitor Defensivo (W={detector.window_size} · {scope} · Normales: {n_ok} · Alertas: {n_alert})",
        header_style="bold yellow",
        padding=(0, 1),
    )
    table.add_column("Flujo (Src->Dst)", style="cyan", no_wrap=True)
    table.add_column("Pkt", justify="right", no_wrap=True)
    table.add_column("H_in", justify="right", no_wrap=True)
    table.add_column("H_vt", justify="right", no_wrap=True)
    table.add_column("11..15", justify="center", no_wrap=True)
    table.add_column("Estado", justify="center", no_wrap=True)
    table.add_column("μs", justify="right", no_wrap=True)

    if err_msg:
        table.add_row(f"Error: {err_msg}", "-", "-", "-", "-", "[red]ERROR[/red]", "-")
        return table

    if not flows:
        table.add_row("Esperando pings ICMP...", "0", "-", "-", "-", "[dim]ESPERANDO[/dim]", "-")
        return table

    for item in flows:
        src, dst, _icmp_id = item.flow
        uv_txt = "[green]00 OK[/green]" if item.tv_usec_ok else "[red]NO-00[/red]"
        if item.vert_alert:
            verdict = "[bold red]ALERTA VERT[/bold red]"
        elif item.hybrid_alert:
            verdict = "[bold red]ALERTA HIBRIDO[/bold red]"
        elif item.intra_alert:
            verdict = "[yellow]ALERTA INTRA[/yellow]"
        else:
            verdict = "[bold green]NORMAL[/bold green]"
        table.add_row(
            f"{src}->{dst}",
            str(item.packet_count),
            f"{item.h_intra:.2f}",
            f"{item.h_vert_static:.3f}",
            uv_txt,
            verdict,
            f"{item.proc_us:.0f}",
        )
    return table


def _build_detector_view(
    detector: PositionalEntropyDetector,
    *,
    iface: str | None = None,
    err_msg: str | None = None,
) -> Group:
    """Render the live defensive monitor table together with legend and hotkeys."""
    table = _build_detector_table(detector, iface=iface, err_msg=err_msg)
    legend = Text()
    legend.append(
        "H_in: entropía intra [4.60..5.35] · H_vt: entropía vertical 16..47 (>0.50 alerta) "
        "· 11..15: tv_usec Linux (00 OK)\n",
        style="dim",
    )
    legend.append("[3] W=3 · [5] W=5 · [0] W=10 · [c] Limpiar · [q / Ctrl+C] Volver", style="bold cyan")
    footer = Panel(legend, border_style="yellow", padding=(0, 1))
    return Group(table, footer)


def _mode_watch(console: Console) -> None:
    if console.is_terminal:
        console.clear()
    console.rule("[bold yellow]VIGILAR (Detector Defensivo en Vivo)[/bold yellow]")
    _ensure_root_warning(console)

    iface: str | None = None
    state = {"detector": PositionalEntropyDetector(window_size=5)}
    sniffer = PassiveICMPSniffer()
    stop_event = threading.Event()
    lock = threading.Lock()
    sniff_err: dict[str, str | None] = {"msg": None}

    def _on_echo(src_ip: str, dst_ip: str, icmp_id: int, payload56: bytes) -> None:
        with lock:
            state["detector"].observe(src_ip, dst_ip, icmp_id, payload56)

    def _run_sniffer() -> None:
        try:
            sniffer.sniff(stop_event, _on_echo, iface=iface)
        except PermissionError:
            sniff_err["msg"] = "Requiere sudo"
        except Exception as exc:
            sniff_err["msg"] = str(exc)

    worker = threading.Thread(target=_run_sniffer, daemon=True)
    worker.start()

    if not sys.stdin.isatty():
        try:
            with Live(
                _build_detector_view(state["detector"], iface=iface),
                console=console,
                refresh_per_second=3,
                vertical_overflow="crop",
            ) as live:
                while not stop_event.is_set():
                    time.sleep(0.25)
                    with lock:
                        live.update(_build_detector_view(state["detector"], iface=iface, err_msg=sniff_err["msg"]))
                    if sniff_err["msg"] is not None:
                        break
        except KeyboardInterrupt:
            stop_event.set()
        finally:
            stop_event.set()
            worker.join(timeout=1.0)
        return

    fd = sys.stdin.fileno()
    old_term = termios.tcgetattr(fd)
    try:
        tty.setcbreak(fd)
        with Live(
            _build_detector_view(state["detector"], iface=iface),
            console=console,
            refresh_per_second=4,
            vertical_overflow="crop",
        ) as live:
            while not stop_event.is_set():
                ready, _, _ = select.select([fd], [], [], 0.25)
                if ready:
                    raw_bytes = os.read(fd, 32)
                    if b"\x03" in raw_bytes:
                        break
                    for ch in raw_bytes.decode("utf-8", errors="ignore"):
                        if ch in ("q", "Q"):
                            stop_event.set()
                            break
                        if ch == "3":
                            with lock:
                                state["detector"] = PositionalEntropyDetector(window_size=3)
                        elif ch == "5":
                            with lock:
                                state["detector"] = PositionalEntropyDetector(window_size=5)
                        elif ch == "0":
                            with lock:
                                state["detector"] = PositionalEntropyDetector(window_size=10)
                        elif ch in ("c", "C"):
                            with lock:
                                state["detector"].reset()
                with lock:
                    live.update(_build_detector_view(state["detector"], iface=iface, err_msg=sniff_err["msg"]))
                if sniff_err["msg"] is not None:
                    break
    except KeyboardInterrupt:
        pass
    finally:
        stop_event.set()
        termios.tcsetattr(fd, termios.TCSADRAIN, old_term)
        worker.join(timeout=1.0)


def _build_main_menu_options() -> list[MenuOption]:
    """Return the streamlined main menu with only the 2 core TIF workflows."""
    return [
        MenuOption(
            "chat",
            "CONVERSAR",
            "Enviar y recibir mensajes cifrados, abrir puerto (/abrir) y latido (/latido) con vista X-Ray 84 B",
        ),
        MenuOption(
            "watch",
            "VIGILAR",
            "Detector defensivo en vivo: compara ping normal vs. Chameleon-Ping (sin contraseña)",
        ),
        MenuOption("exit", "Salir", "Cerrar aplicación"),
    ]


def run_tui(initial_key: str | None = None) -> None:
    """Launch the streamlined arrow-key and number-key Rich TUI for Chameleon-Ping."""
    console = Console()
    keys: KeyBundle | None = derive_keys(initial_key) if initial_key else None
    last_ip: str | None = None

    while True:
        if console.is_terminal:
            console.clear()
        _show_header_banner(console, key_ready=(keys is not None))
        choice = select_menu(console, "¿Qué deseas hacer?", _build_main_menu_options())
        if choice in (None, "exit"):
            break
        if choice == "watch":
            _mode_watch(console)
        elif choice == "chat":
            if keys is None:
                passphrase = ""
                while not passphrase:
                    passphrase = Prompt.ask(
                        "Contraseña compartida (debe coincidir en ambas PCs)",
                        password=True,
                    ).strip()
                keys = derive_keys(passphrase)
            last_ip = _mode_session(console, keys, last_ip)

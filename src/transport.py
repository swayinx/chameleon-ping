"""Raw ICMP socket transport, passive sniffer, temporary firewall control, and LAN IP helper."""

from __future__ import annotations

import ipaddress
import json
import os
import select
import shutil
import socket
import subprocess
import threading
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass, replace
from pathlib import Path

from src.protocol import ICMP_ECHO_REPLY, ICMP_ECHO_REQUEST, ICMP_PACKET_LEN, PAYLOAD_LEN


@dataclass(frozen=True)
class InterfaceInfo:
    """Network interface name, state, and assigned IPv4 addresses."""

    name: str
    state: str
    ipv4: tuple[str, ...]


@dataclass(frozen=True)
class NetworkProfile:
    """Detected host network posture determining send/receive capabilities."""

    mode: str  # "cable_lan" | "public_server" | "nat_client"
    can_receive: bool
    can_send: bool
    iface: str | None
    local_ip: str | None
    peer_ip: str | None
    summary: str
    receive_block_reason: str
    device_label: str = ""
    public_ip: str | None = None


def extract_icmp_from_ip_packet(raw: bytes) -> tuple[str, str, bytes] | None:
    """Parse an IPv4 packet received on SOCK_RAW and return (src_ip, dst_ip, icmp_bytes)."""
    if len(raw) < 28 or (raw[0] >> 4) != 4:
        return None
    ihl = (raw[0] & 0x0F) * 4
    if ihl < 20 or raw[9] != 1 or len(raw) < ihl + 8:
        return None
    src_ip = socket.inet_ntoa(raw[12:16])
    dst_ip = socket.inet_ntoa(raw[16:20])
    return src_ip, dst_ip, raw[ihl:]


def extract_icmp_from_ethernet_frame(frame: bytes) -> tuple[str, str, bytes] | None:
    """Parse a 14-byte Ethernet II frame carrying IPv4/ICMP (used by AF_PACKET)."""
    if len(frame) < 14 + 28 or frame[12:14] != b"\x08\x00":
        return None
    return extract_icmp_from_ip_packet(frame[14:])


def _open_raw_icmp_socket(iface: str | None = None, timeout: float = 0.25) -> socket.socket:
    sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
    sock.settimeout(timeout)
    if iface:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, iface.encode("utf-8") + b"\x00")
    return sock


class RawICMPTransport:
    """Raw ICMP socket sender/listener enforcing Strict Echo Mirroring."""

    def send_echo_and_wait_reply(
        self,
        dst_ip: str,
        icmp_packet: bytes,
        icmp_id: int,
        icmp_seq: int,
        *,
        timeout: float = 2.0,
        iface: str | None = None,
    ) -> tuple[float | None, bool]:
        """Send a 64 B ICMP Echo Request and wait for a mirrored Echo Reply."""
        sent_payload = icmp_packet[8:]
        sock = _open_raw_icmp_socket(iface=iface, timeout=0.2)
        try:
            t_start = time.monotonic()
            sock.sendto(icmp_packet, (dst_ip, 0))
            deadline = t_start + timeout
            while time.monotonic() < deadline:
                remaining = max(0.01, deadline - time.monotonic())
                ready, _, _ = select.select([sock], [], [], min(0.2, remaining))
                if not ready:
                    continue
                raw, _addr = sock.recvfrom(4096)
                parsed = extract_icmp_from_ip_packet(raw)
                if parsed is None:
                    continue
                src_ip, _dst, icmp_bytes = parsed
                if src_ip != dst_ip or len(icmp_bytes) < 8:
                    continue
                r_type, r_code, _csum, r_id, r_seq = (
                    icmp_bytes[0],
                    icmp_bytes[1],
                    int.from_bytes(icmp_bytes[2:4], "big"),
                    int.from_bytes(icmp_bytes[4:6], "big"),
                    int.from_bytes(icmp_bytes[6:8], "big"),
                )
                if (
                    r_type == ICMP_ECHO_REPLY
                    and r_code == 0
                    and r_id == (icmp_id & 0xFFFF)
                    and r_seq == (icmp_seq & 0xFFFF)
                ):
                    rtt_ms = (time.monotonic() - t_start) * 1000.0
                    mirrored_ok = icmp_bytes[8:] == sent_payload
                    return rtt_ms, mirrored_ok
            return None, False
        finally:
            sock.close()

    def listen_echo_requests(
        self,
        stop_event: threading.Event,
        on_packet: Callable[[str, str, bytes], None],
        *,
        iface: str | None = None,
    ) -> None:
        """Listen for incoming 64-byte ICMP Echo Requests until stop_event is set."""
        sock = _open_raw_icmp_socket(iface=iface, timeout=0.25)
        try:
            while not stop_event.is_set():
                try:
                    ready, _, _ = select.select([sock], [], [], 0.25)
                    if not ready:
                        continue
                    raw, _addr = sock.recvfrom(4096)
                except (InterruptedError, BlockingIOError, TimeoutError):
                    continue
                parsed = extract_icmp_from_ip_packet(raw)
                if parsed is None:
                    continue
                src_ip, dst_ip, icmp_bytes = parsed
                if len(icmp_bytes) == ICMP_PACKET_LEN and icmp_bytes[0] == ICMP_ECHO_REQUEST and icmp_bytes[1] == 0:
                    on_packet(src_ip, dst_ip, icmp_bytes)
        finally:
            sock.close()


class PassiveICMPSniffer:
    """Non-intrusive passive ICMP Echo observer capturing both incoming and outgoing traffic."""

    def sniff(
        self,
        stop_event: threading.Event,
        on_echo: Callable[[str, str, int, bytes], None],
        *,
        iface: str | None = None,
    ) -> None:
        """Capture incoming and outgoing 56-byte ICMP Echo Requests via ETH_P_ALL."""
        use_packet = hasattr(socket, "AF_PACKET")
        if use_packet:
            # ETH_P_ALL (0x0003) is required on Linux AF_PACKET to receive PACKET_OUTGOING frames
            sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003))
            sock.setblocking(False)
            if iface:
                sock.bind((iface, 0))
        else:
            sock = _open_raw_icmp_socket(iface=iface, timeout=0.25)

        try:
            while not stop_event.is_set():
                try:
                    ready, _, _ = select.select([sock], [], [], 0.25)
                    if not ready:
                        continue
                except (InterruptedError, ValueError):
                    continue

                for _ in range(64):
                    if stop_event.is_set():
                        break
                    try:
                        raw, addr = sock.recvfrom(4096)
                    except (InterruptedError, BlockingIOError, TimeoutError):
                        break

                    if use_packet:
                        if len(addr) >= 3 and addr[0] == "lo" and addr[2] == 4:
                            continue
                        parsed = extract_icmp_from_ethernet_frame(raw)
                    else:
                        parsed = extract_icmp_from_ip_packet(raw)

                    if parsed is None:
                        continue
                    src_ip, dst_ip, icmp_bytes = parsed
                    if len(icmp_bytes) < 8 + PAYLOAD_LEN or icmp_bytes[0] != ICMP_ECHO_REQUEST:
                        continue
                    icmp_id = int.from_bytes(icmp_bytes[4:6], "big")
                    payload = icmp_bytes[8 : 8 + PAYLOAD_LEN]
                    on_echo(src_ip, dst_ip, icmp_id, payload)
        finally:
            sock.close()


class FirewallManager:
    """Temporary firewall rule controller for SBA port opening with automatic TTL close."""

    def __init__(self, *, dry_run: bool = False) -> None:
        self.dry_run = dry_run
        self._backend = "dry-run" if dry_run else self._detect_backend()
        self._lock = threading.Lock()
        self._active: dict[tuple[str, int, str], threading.Timer] = {}

    @property
    def backend(self) -> str:
        return self._backend

    @staticmethod
    def _detect_backend() -> str:
        if shutil.which("ufw"):
            proc = subprocess.run(["ufw", "status"], capture_output=True, text=True, check=False)
            if proc.returncode == 0 and "Status: active" in proc.stdout:
                return "ufw"
        if shutil.which("iptables"):
            return "iptables"
        return "none"

    def open_port(
        self,
        src_ip: str,
        port: int,
        proto: str = "tcp",
        ttl: int = 60,
        on_close: Callable[[str, int, str], None] | None = None,
    ) -> str:
        """Open a port temporarily for src_ip and schedule automatic revocation after ttl seconds."""
        key = (src_ip, port, proto)
        with self._lock:
            existing = self._active.pop(key, None)
            if existing is not None:
                existing.cancel()

            status = self._apply_open(src_ip, port, proto)
            timer = threading.Timer(ttl, self._auto_close, args=(key, on_close))
            timer.daemon = True
            timer.start()
            self._active[key] = timer
            return status

    def _apply_open(self, src_ip: str, port: int, proto: str) -> str:
        if self._backend == "ufw":
            cmd = ["ufw", "insert", "1", "allow", "from", src_ip, "to", "any", "port", str(port), "proto", proto]
            proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
            if proc.returncode == 0:
                return f"ufw (abierto {port}/{proto} para {src_ip})"
            return f"ufw falló ({proc.stderr.strip()})"
        if self._backend == "iptables":
            cmd = ["iptables", "-I", "INPUT", "1", "-s", src_ip, "-p", proto, "--dport", str(port), "-j", "ACCEPT"]
            proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
            if proc.returncode == 0:
                return f"iptables (abierto {port}/{proto} para {src_ip})"
            return f"iptables falló ({proc.stderr.strip()})"
        return f"simulado (abierto {port}/{proto} para {src_ip})"

    def _apply_close(self, src_ip: str, port: int, proto: str) -> None:
        if self._backend == "ufw":
            cmd = ["ufw", "delete", "allow", "from", src_ip, "to", "any", "port", str(port), "proto", proto]
            subprocess.run(cmd, capture_output=True, text=True, check=False)
        elif self._backend == "iptables":
            cmd = ["iptables", "-D", "INPUT", "-s", src_ip, "-p", proto, "--dport", str(port), "-j", "ACCEPT"]
            subprocess.run(cmd, capture_output=True, text=True, check=False)

    def _auto_close(
        self,
        key: tuple[str, int, str],
        on_close: Callable[[str, int, str], None] | None,
    ) -> None:
        src_ip, port, proto = key
        with self._lock:
            self._active.pop(key, None)
        self._apply_close(src_ip, port, proto)
        if on_close is not None:
            on_close(src_ip, port, proto)

    def close_all(self) -> None:
        """Immediately revoke all temporary rules on exit."""
        with self._lock:
            items = list(self._active.items())
            self._active.clear()
        for (src_ip, port, proto), timer in items:
            timer.cancel()
            self._apply_close(src_ip, port, proto)


class LanHelper:
    """Utilities to detect Ethernet interfaces and assign temporary LAN IPs for 2-PC cable demos."""

    @staticmethod
    def list_interfaces() -> list[InterfaceInfo]:
        """List non-loopback network interfaces and their IPv4 addresses."""
        proc = subprocess.run(["ip", "-j", "addr"], capture_output=True, text=True, check=False)
        if proc.returncode != 0:
            return []
        try:
            data = json.loads(proc.stdout)
        except json.JSONDecodeError:
            return []
        interfaces: list[InterfaceInfo] = []
        for entry in data:
            name = str(entry.get("ifname", ""))
            if not name or name == "lo":
                continue
            state = str(entry.get("operstate", "UNKNOWN"))
            ips = tuple(
                f"{addr['local']}/{addr['prefixlen']}"
                for addr in entry.get("addr_info", [])
                if addr.get("family") == "inet"
            )
            interfaces.append(InterfaceInfo(name=name, state=state, ipv4=ips))
        return interfaces

    @classmethod
    def pick_ethernet_iface(cls) -> str | None:
        """Select the most likely wired Ethernet interface name."""
        ifaces = cls.list_interfaces()
        for prefix in ("eno", "enp", "eth"):
            for iface in ifaces:
                if iface.name.startswith(prefix):
                    return iface.name
        return ifaces[0].name if ifaces else None

    @staticmethod
    def configure_lan_ip(iface: str, role: str) -> tuple[bool, str]:
        """Assign 192.168.50.1/24 (pc1) or 192.168.50.2/24 (pc2) temporarily to iface."""
        cidr = "192.168.50.1/24" if role == "pc1" else "192.168.50.2/24"
        if os.geteuid() != 0:
            return (
                False,
                f"Requiere root. Ejecuta: sudo ip addr replace {cidr} dev {iface} && sudo ip link set {iface} up",
            )
        p1 = subprocess.run(["ip", "addr", "replace", cidr, "dev", iface], capture_output=True, text=True, check=False)
        p2 = subprocess.run(["ip", "link", "set", iface, "up"], capture_output=True, text=True, check=False)
        if p1.returncode == 0 and p2.returncode == 0:
            return True, f"Interfaz {iface} configurada con {cidr} [UP]"
        err = (p1.stderr or p2.stderr).strip()
        return False, f"Error configurando {iface}: {err}"

    @staticmethod
    def ping_peer(peer_ip: str, count: int = 2) -> tuple[bool, str]:
        """Run standard Linux ping to verify physical Ethernet cable connectivity."""
        proc = subprocess.run(
            ["ping", "-c", str(count), "-W", "1", peer_ip],
            capture_output=True,
            text=True,
            check=False,
        )
        return proc.returncode == 0, proc.stdout.strip() or proc.stderr.strip()

    @staticmethod
    def infer_cable_peer() -> tuple[str, str, str] | None:
        """If a wired interface already has 192.168.50.1 or .2, return (iface, local_ip, peer_ip)."""
        for item in LanHelper.list_interfaces():
            for cidr in item.ipv4:
                ip = cidr.split("/")[0]
                if ip == "192.168.50.1":
                    return item.name, "192.168.50.1", "192.168.50.2"
                if ip == "192.168.50.2":
                    return item.name, "192.168.50.2", "192.168.50.1"
        return None

    @staticmethod
    def probe_icmp_reachability(peer_ip: str) -> tuple[bool, float | None]:
        """Probe whether peer_ip responds to standard ICMP Echo within 1 second."""
        proc = subprocess.run(
            ["ping", "-c", "1", "-W", "1", peer_ip],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            return False, None
        for token in proc.stdout.split():
            if token.startswith("time="):
                try:
                    return True, float(token.split("=", 1)[1])
                except ValueError:
                    return True, None
        return True, None

    @staticmethod
    def read_dmi_strings() -> str:
        """Read DMI vendor/asset identifiers to detect cloud VPS environments."""
        parts: list[str] = []
        for fname in ("chassis_asset_tag", "sys_vendor", "product_name"):
            path = Path("/sys/class/dmi/id") / fname
            try:
                text = path.read_text(encoding="utf-8", errors="ignore").strip()
                if text:
                    parts.append(text)
            except OSError:
                continue
        return " ".join(parts)

    @staticmethod
    def classify_network_profile(interfaces: list[InterfaceInfo], dmi_text: str = "") -> NetworkProfile:
        """Classify host as cable_lan, public_server, or nat_client behind a router."""
        cloud_markers = (
            "oraclecloud",
            "amazon ec2",
            "google compute",
            "digitalocean",
            "hetzner",
            "linode",
            "vultr",
            "azure",
            "ovh",
            "scaleway",
        )
        wired_prefixes = ("eno", "enp", "eth", "veth")
        dmi_lower = dmi_text.lower()
        is_cloud = any(marker in dmi_lower for marker in cloud_markers)

        def _first_ip(iface: InterfaceInfo) -> str | None:
            return iface.ipv4[0].split("/")[0] if iface.ipv4 else None

        def _is_public_ip(ip_str: str) -> bool:
            try:
                addr = ipaddress.IPv4Address(ip_str)
            except ipaddress.AddressValueError:
                return False
            return not (
                addr.is_private
                or addr.is_loopback
                or addr.is_link_local
                or addr.is_multicast
                or addr.is_reserved
            )

        # Priority 1: Direct cable LAN (192.168.50.1/.2 or wired interface UP with IPv4 on non-cloud hardware)
        for iface in interfaces:
            for cidr in iface.ipv4:
                ip = cidr.split("/")[0]
                if ip in ("192.168.50.1", "192.168.50.2"):
                    peer = "192.168.50.2" if ip == "192.168.50.1" else "192.168.50.1"
                    return NetworkProfile(
                        mode="cable_lan",
                        can_receive=True,
                        can_send=True,
                        iface=iface.name,
                        local_ip=ip,
                        peer_ip=peer,
                        summary=f"Cable LAN directo en {iface.name} ({ip}) · par {peer}",
                        receive_block_reason="",
                        device_label="PC en Red LAN directa (Cable Ethernet)",
                    )

        if not is_cloud:
            for iface in interfaces:
                ip = _first_ip(iface)
                if iface.name.startswith(wired_prefixes) and iface.state.upper() == "UP" and ip:
                    return NetworkProfile(
                        mode="cable_lan",
                        can_receive=True,
                        can_send=True,
                        iface=iface.name,
                        local_ip=ip,
                        peer_ip=None,
                        summary=f"Red cableada directa en {iface.name} ({ip})",
                        receive_block_reason="",
                        device_label="PC en Red LAN directa (Cable Ethernet)",
                    )

        # Priority 2: Direct public IPv4 or Cloud VPS with 1:1 public NAT
        for iface in interfaces:
            for cidr in iface.ipv4:
                ip = cidr.split("/")[0]
                if _is_public_ip(ip):
                    return NetworkProfile(
                        mode="public_server",
                        can_receive=True,
                        can_send=True,
                        iface=iface.name,
                        local_ip=ip,
                        peer_ip=None,
                        summary=f"Servidor con IP pública directa en {iface.name} ({ip})",
                        receive_block_reason="",
                        device_label="Servidor con IP pública directa",
                        public_ip=ip,
                    )

        if is_cloud:
            active = next((i for i in interfaces if i.state.upper() == "UP" and _first_ip(i)), None)
            if active is None:
                active = next((i for i in interfaces if _first_ip(i)), None)
            ip = _first_ip(active) if active else None
            iface_name = active.name if active else None
            cloud_label = (
                "Servidor VPS / Cloud (Oracle Cloud)" if "oraclecloud" in dmi_lower else "Servidor VPS / Cloud"
            )
            return NetworkProfile(
                mode="public_server",
                can_receive=True,
                can_send=True,
                iface=iface_name,
                local_ip=ip,
                peer_ip=None,
                summary=f"{cloud_label} ({iface_name or 'eth'}: {ip or 'sin IP'})",
                receive_block_reason="",
                device_label=cloud_label,
            )

        # Priority 3: Client inside a private router/Wi-Fi subnet behind NAT (cannot receive unsolicited Internet pings)
        active = next((i for i in interfaces if i.state.upper() == "UP" and _first_ip(i)), None)
        if active is None:
            active = next((i for i in interfaces if _first_ip(i)), None)
        iface_name = active.name if active else "red"
        local_ip = _first_ip(active) if active else "sin IP"
        wired = next((i for i in interfaces if i.name.startswith(wired_prefixes)), None)
        eth_note = f" ({wired.name}: {wired.state})" if wired else ""
        reason = (
            f"No disponible: estás en una subred privada detrás de un router NAT ({iface_name}: {local_ip}) "
            f"sin IP pública ni cable Ethernet activo{eth_note}. Desde Internet ningún equipo puede iniciar pings "
            f"hacia tu laptop; conecta el cable Ethernet (opción CABLE ETHERNET) o usa un VPS como receptor."
        )
        return NetworkProfile(
            mode="nat_client",
            can_receive=False,
            can_send=True,
            iface=iface_name,
            local_ip=local_ip,
            peer_ip=None,
            summary="Solo envío saliente (tras router NAT)",
            receive_block_reason=reason,
            device_label="Laptop / PC personal (tras router NAT)",
        )

    _cached_public_ip: str | None = None
    _public_ip_checked: bool = False

    @classmethod
    def detect_public_ip(cls, timeout: float = 1.5) -> str | None:
        """Resolve public IPv4 once for cloud/VPS hosts behind 1:1 NAT."""
        if cls._public_ip_checked:
            return cls._cached_public_ip
        cls._public_ip_checked = True
        for url in ("https://api.ipify.org", "https://ifconfig.me/ip"):
            try:
                req = urllib.request.Request(url, headers={"User-Agent": "chameleon-ping/1.0"})
                with urllib.request.urlopen(req, timeout=timeout) as resp:
                    candidate = resp.read(64).decode("utf-8", errors="ignore").strip()
                addr = ipaddress.IPv4Address(candidate)
                if not (addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_multicast):
                    cls._cached_public_ip = str(addr)
                    return cls._cached_public_ip
            except (urllib.error.URLError, TimeoutError, ValueError, OSError):
                continue
        return None

    @classmethod
    def detect_network_profile(cls) -> NetworkProfile:
        """Detect live network posture using current interfaces and DMI vendor tags."""
        profile = cls.classify_network_profile(cls.list_interfaces(), cls.read_dmi_strings())
        if profile.mode == "public_server" and profile.public_ip is None:
            return replace(profile, public_ip=cls.detect_public_ip())
        return profile

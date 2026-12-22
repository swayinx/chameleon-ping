"""Chameleon-Ping core protocol: 56 B ICMP payload, ChaCha20-Poly1305 AEAD, and Base32 shaping."""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import os
import socket
import struct
import time
from collections.abc import Callable
from dataclasses import dataclass, field

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

ICMP_ECHO_REQUEST = 8
ICMP_ECHO_REPLY = 0
ICMP_CODE = 0
ICMP_HEADER_LEN = 8
PAYLOAD_LEN = 56
ICMP_PACKET_LEN = ICMP_HEADER_LEN + PAYLOAD_LEN  # 64 B (84 B IPv4 total)

CHAMELEON_OFFSET = 8
CHAMELEON_LEN = 40
TAIL_OFFSET = 48
STATIC_TAIL = b"01234567"  # 0x30..0x37

BASE32_OFFSET = 0x10
BASE32_END = 0x2F
RAW_CAPACITY = 25  # 40 * 5 bits = 200 bits
POLY1305_TAG_LEN = 16
PLAINTEXT_LEN = 9  # 72 bits
PROTO_VERSION = b"\x01\x00"
FRAG_DATA_LEN = 7
MAX_MESSAGE_BYTES = 140

ACTION_OPEN_TCP = 0x01
ACTION_OPEN_UDP = 0x02
ACTION_REVOKE = 0x03
ACTION_WG_TRIGGER = 0x04

_HKDF_SALT = b"chameleon-ping-unsa-v1"
_HKDF_INFO = b"aead+bind"


class ProtocolError(ValueError):
    """Raised when an ICMP packet or Chameleon-Ping frame is malformed."""


class AuthenticationError(ProtocolError):
    """Raised when AEAD tag, MAC binding, replay check, or clock window fails."""


@dataclass(frozen=True)
class KeyBundle:
    """Symmetric keys derived from a shared passphrase via HKDF-SHA256."""

    aead_key: bytes
    bind_key: bytes


@dataclass(frozen=True)
class DecryptedPacket:
    """Authenticated Chameleon-Ping packet unpacked from an ICMP Echo frame."""

    icmp_type: int
    icmp_id: int
    icmp_seq: int
    tv_sec: int
    payload56: bytes
    plaintext9: bytes


@dataclass(frozen=True)
class HeartbeatFrame:
    """Single-packet cryptographic integrity heartbeat (72 bits)."""

    node_id: int
    status_flags: int
    monotonic_seq: int
    config_hash26: int


@dataclass(frozen=True)
class SBAFragment:
    """One fragment of a 3-packet Single-Burst Authorization burst."""

    burst_id: int
    frag_idx: int
    burst_len: int
    frag_data: bytes


@dataclass(frozen=True)
class MessageFragment:
    """One fragment of a short encrypted text message."""

    msg_id: int
    chunk_idx: int
    is_last: bool
    frag_data: bytes


@dataclass(frozen=True)
class SBAMessage:
    """Reassembled and verified Single-Burst Authorization request."""

    burst_id: int
    client_id: int
    action_code: int
    target_port: int
    open_ttl: int
    authorize_ipv4: str
    subsec_nonce: bytes
    tv_sec: int


@dataclass(frozen=True)
class ShortMessage:
    """Reassembled short UTF-8 message."""

    msg_id: int
    text: str
    packet_count: int


@dataclass
class _PartialSBA:
    created_at: float
    tv_sec_by_idx: dict[int, int] = field(default_factory=dict)
    frags: dict[int, bytes] = field(default_factory=dict)


@dataclass
class _PartialMsg:
    created_at: float
    total_chunks: int | None = None
    chunks: dict[int, bytes] = field(default_factory=dict)


def derive_keys(passphrase: str) -> KeyBundle:
    """Derive 256-bit ChaCha20-Poly1305 and BLAKE2s binding keys from a passphrase."""
    secret = passphrase.encode("utf-8")
    if not secret:
        raise ValueError("La contraseña compartida no puede estar vacía.")
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=64,
        salt=_HKDF_SALT,
        info=_HKDF_INFO,
    )
    derived = hkdf.derive(secret)
    return KeyBundle(aead_key=derived[:32], bind_key=derived[32:64])


def icmp_checksum(data: bytes) -> int:
    """Compute the RFC 1071 16-bit one's complement Internet checksum."""
    if len(data) % 2 == 1:
        data = data + b"\x00"
    acc = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while acc >> 16:
        acc = (acc & 0xFFFF) + (acc >> 16)
    return (~acc) & 0xFFFF


def verify_icmp_checksum(packet: bytes) -> bool:
    """Return True if the ICMP packet passes RFC 1071 checksum verification."""
    return len(packet) >= ICMP_HEADER_LEN and icmp_checksum(packet) == 0


def encode_base32_shaped(raw25: bytes) -> bytes:
    """Project 25 raw bytes (200 bits) onto 40 bytes in the native 0x10..0x2f alphabet."""
    if len(raw25) != RAW_CAPACITY:
        raise ProtocolError(f"Se esperaban {RAW_CAPACITY} bytes crudos, llegaron {len(raw25)}.")
    bits = int.from_bytes(raw25, "big")
    out = bytearray(CHAMELEON_LEN)
    for idx in range(CHAMELEON_LEN):
        shift = 200 - 5 * (idx + 1)
        out[idx] = BASE32_OFFSET + ((bits >> shift) & 0x1F)
    return bytes(out)


def decode_base32_shaped(shaped40: bytes) -> bytes:
    """Invert Base32 shaping from 40 bytes in 0x10..0x2f back into 25 raw bytes."""
    if len(shaped40) != CHAMELEON_LEN:
        raise ProtocolError(f"Se esperaban {CHAMELEON_LEN} bytes shaped, llegaron {len(shaped40)}.")
    bits = 0
    for byte in shaped40:
        if byte < BASE32_OFFSET or byte > BASE32_END:
            raise ProtocolError(f"Byte fuera del alfabeto 0x10..0x2f: 0x{byte:02x}")
        bits = (bits << 5) | (byte - BASE32_OFFSET)
    return bits.to_bytes(RAW_CAPACITY, "big")


def build_nonce(tv_sec: int, icmp_id: int, icmp_seq: int) -> bytes:
    """Build the 12-byte implicit ChaCha20-Poly1305 nonce without spending payload bytes."""
    return struct.pack("<QHH", tv_sec, icmp_id & 0xFFFF, icmp_seq & 0xFFFF)


def build_aad(
    icmp_type: int,
    icmp_code: int,
    icmp_id: int,
    icmp_seq: int,
    tv_sec: int,
    tail: bytes = STATIC_TAIL,
) -> bytes:
    """Build the 24-byte Additional Authenticated Data binding headers, clock, and tail."""
    if len(tail) != 8:
        raise ProtocolError("La cola estática debe medir exactamente 8 bytes.")
    return (
        struct.pack("!BBHH", icmp_type, icmp_code, icmp_id & 0xFFFF, icmp_seq & 0xFFFF)
        + struct.pack("<Q", tv_sec)
        + tail
        + PROTO_VERSION
    )


def build_icmp_packet(
    keys: KeyBundle,
    plaintext9: bytes,
    icmp_id: int,
    icmp_seq: int,
    tv_sec: int | None = None,
    icmp_type: int = ICMP_ECHO_REQUEST,
) -> tuple[bytes, bytes, int]:
    """Encrypt 9 bytes with ChaCha20-Poly1305, shape to Base32, and pack 64 B ICMP."""
    if len(plaintext9) != PLAINTEXT_LEN:
        raise ProtocolError(f"El bloque útil debe medir exactamente {PLAINTEXT_LEN} bytes.")
    ts = int(time.time()) if tv_sec is None else int(tv_sec)
    nonce = build_nonce(ts, icmp_id, icmp_seq)
    aad = build_aad(icmp_type, ICMP_CODE, icmp_id, icmp_seq, ts, STATIC_TAIL)
    ct_and_tag = ChaCha20Poly1305(keys.aead_key).encrypt(nonce, plaintext9, aad)
    shaped = encode_base32_shaped(ct_and_tag)
    payload56 = struct.pack("<Q", ts) + shaped + STATIC_TAIL
    hdr_zero = struct.pack("!BBHHH", icmp_type, ICMP_CODE, 0, icmp_id & 0xFFFF, icmp_seq & 0xFFFF)
    csum = icmp_checksum(hdr_zero + payload56)
    hdr = struct.pack("!BBHHH", icmp_type, ICMP_CODE, csum, icmp_id & 0xFFFF, icmp_seq & 0xFFFF)
    return hdr + payload56, payload56, ts


def decrypt_icmp_packet(
    keys: KeyBundle,
    icmp_bytes: bytes,
    expected_type: int | None = ICMP_ECHO_REQUEST,
) -> DecryptedPacket:
    """Validate RFC 1071 checksum, tail, Base32 alphabet, and ChaCha20-Poly1305 tag."""
    if len(icmp_bytes) != ICMP_PACKET_LEN:
        raise ProtocolError(f"Longitud ICMP inválida: {len(icmp_bytes)} B (esperado {ICMP_PACKET_LEN} B).")
    if not verify_icmp_checksum(icmp_bytes):
        raise ProtocolError("Checksum ICMP RFC 1071 inválido.")
    icmp_type, icmp_code, _csum, icmp_id, icmp_seq = struct.unpack("!BBHHH", icmp_bytes[:8])
    if icmp_code != ICMP_CODE:
        raise ProtocolError(f"Código ICMP inválido: {icmp_code}.")
    if expected_type is not None and icmp_type != expected_type:
        raise ProtocolError(f"Tipo ICMP inesperado: {icmp_type} (esperado {expected_type}).")

    payload56 = icmp_bytes[8:]
    tail = payload56[TAIL_OFFSET:PAYLOAD_LEN]
    if tail != STATIC_TAIL:
        raise ProtocolError("Cola estática distinta de '01234567'.")

    tv_sec = struct.unpack("<Q", payload56[:CHAMELEON_OFFSET])[0]
    raw25 = decode_base32_shaped(payload56[CHAMELEON_OFFSET:TAIL_OFFSET])
    nonce = build_nonce(tv_sec, icmp_id, icmp_seq)
    aad = build_aad(icmp_type, icmp_code, icmp_id, icmp_seq, tv_sec, tail)
    try:
        plaintext9 = ChaCha20Poly1305(keys.aead_key).decrypt(nonce, raw25, aad)
    except InvalidTag as exc:
        raise AuthenticationError("Autenticación ChaCha20-Poly1305 rechazada (clave o AAD inválidos).") from exc

    return DecryptedPacket(
        icmp_type=icmp_type,
        icmp_id=icmp_id,
        icmp_seq=icmp_seq,
        tv_sec=tv_sec,
        payload56=payload56,
        plaintext9=plaintext9,
    )


def encode_heartbeat(
    node_id: int,
    status_flags: int,
    monotonic_seq: int,
    config_hash26: int,
) -> bytes:
    """Pack a 72-bit Single-Packet Heartbeat (Frag_Idx = 11)."""
    if not (0 <= node_id <= 0xFFF):
        raise ValueError("node_id fuera de rango (0..4095).")
    if not (0 <= status_flags <= 0xFF):
        raise ValueError("status_flags fuera de rango (0..255).")
    if not (0 <= monotonic_seq <= 0xFFFFFF):
        raise ValueError("monotonic_seq fuera de rango (24 bits).")
    if not (0 <= config_hash26 <= 0x3FFFFFF):
        raise ValueError("config_hash26 fuera de rango (26 bits).")
    word = (
        (node_id << 60)
        | (0b11 << 58)
        | (status_flags << 50)
        | (monotonic_seq << 26)
        | config_hash26
    )
    return word.to_bytes(PLAINTEXT_LEN, "big")


def decode_heartbeat(pt9: bytes) -> HeartbeatFrame:
    """Unpack a 72-bit Single-Packet Heartbeat frame."""
    if len(pt9) != PLAINTEXT_LEN:
        raise ProtocolError("Longitud inválida para Heartbeat.")
    word = int.from_bytes(pt9, "big")
    if ((word >> 58) & 0b11) != 0b11:
        raise ProtocolError("Bits de tipo no corresponden a Heartbeat (Frag_Idx != 11).")
    return HeartbeatFrame(
        node_id=(word >> 60) & 0xFFF,
        status_flags=(word >> 50) & 0xFF,
        monotonic_seq=(word >> 26) & 0xFFFFFF,
        config_hash26=word & 0x3FFFFFF,
    )


def _pack_sba_header(burst_id: int, frag_idx: int, burst_len: int = 0b10) -> bytes:
    header16 = ((burst_id & 0xFFF) << 4) | ((frag_idx & 0b11) << 2) | (burst_len & 0b11)
    return struct.pack("!H", header16)


def compute_sba_bind_mac(
    keys: KeyBundle,
    burst_id: int,
    tv_sec_pkt1: int,
    frag1_data: bytes,
    frag2_data: bytes,
) -> bytes:
    """Compute the 56-bit anti-splicing BLAKE2s MAC binding all SBA burst fragments."""
    msg = struct.pack("!HQ", burst_id & 0xFFF, tv_sec_pkt1) + frag1_data + frag2_data
    return hashlib.blake2s(msg, key=keys.bind_key, digest_size=FRAG_DATA_LEN).digest()


def encode_sba_burst(
    keys: KeyBundle,
    client_id: int,
    action_code: int,
    target_port: int,
    open_ttl: int,
    authorize_ipv4: str = "0.0.0.0",
    tv_sec_pkt1: int | None = None,
    burst_id: int | None = None,
    subsec_nonce: bytes | None = None,
) -> tuple[list[bytes], int, int]:
    """Build the 3 plaintext blocks (9 B each) of a Single-Burst Authorization transaction."""
    if not (0 <= client_id <= 0xFFFF):
        raise ValueError("client_id fuera de rango (0..65535).")
    if not (0 <= action_code <= 0xFF):
        raise ValueError("action_code fuera de rango (0..255).")
    if not (1 <= target_port <= 0xFFFF):
        raise ValueError("target_port fuera de rango (1..65535).")
    if not (1 <= open_ttl <= 0xFFFF):
        raise ValueError("open_ttl fuera de rango (1..65535).")

    ip_bytes = ipaddress.IPv4Address(authorize_ipv4).packed
    bid = int.from_bytes(os.urandom(2), "big") & 0xFFF if burst_id is None else (burst_id & 0xFFF)
    sub_nonce = os.urandom(3) if subsec_nonce is None else subsec_nonce
    if len(sub_nonce) != 3:
        raise ValueError("subsec_nonce debe medir exactamente 3 bytes.")
    ts1 = int(time.time()) if tv_sec_pkt1 is None else int(tv_sec_pkt1)

    frag1_data = struct.pack("!HBHH", client_id, action_code, target_port, open_ttl)
    frag2_data = ip_bytes + sub_nonce
    frag3_data = compute_sba_bind_mac(keys, bid, ts1, frag1_data, frag2_data)

    pt1 = _pack_sba_header(bid, 0) + frag1_data
    pt2 = _pack_sba_header(bid, 1) + frag2_data
    pt3 = _pack_sba_header(bid, 2) + frag3_data
    return [pt1, pt2, pt3], bid, ts1


def encode_short_message(text: str, msg_id: int | None = None) -> tuple[list[bytes], int]:
    """Fragment a UTF-8 message (<= 140 B) into 9-byte Chameleon-Ping frames."""
    raw = text.encode("utf-8")
    if not (1 <= len(raw) <= MAX_MESSAGE_BYTES):
        raise ValueError(f"El mensaje debe medir entre 1 y {MAX_MESSAGE_BYTES} bytes (llegaron {len(raw)}).")
    mid = (os.urandom(1)[0] & 0x7F) if msg_id is None else (msg_id & 0x7F)
    stream = bytes([len(raw)]) + raw
    total_chunks = (len(stream) + FRAG_DATA_LEN - 1) // FRAG_DATA_LEN
    if total_chunks > 32:
        raise ValueError("Demasiados fragmentos para encabezado de 5 bits.")

    frames: list[bytes] = []
    for idx in range(total_chunks):
        chunk = stream[idx * FRAG_DATA_LEN : (idx + 1) * FRAG_DATA_LEN]
        if len(chunk) < FRAG_DATA_LEN:
            chunk = chunk + b"\x00" * (FRAG_DATA_LEN - len(chunk))
        is_last = 1 if idx == total_chunks - 1 else 0
        header16 = (mid << 9) | ((idx & 0x1F) << 4) | ((is_last & 0b11) << 2) | 0b11
        frames.append(struct.pack("!H", header16) + chunk)
    return frames, mid


def parse_frame(pt9: bytes) -> HeartbeatFrame | SBAFragment | MessageFragment:
    """Dispatch a decrypted 9-byte block into Heartbeat, SBA fragment, or Short Message."""
    if len(pt9) != PLAINTEXT_LEN:
        raise ProtocolError(f"Bloque útil inválido de {len(pt9)} bytes.")
    header16 = struct.unpack("!H", pt9[:2])[0]
    frag_idx = (header16 >> 2) & 0b11
    mode_tail = header16 & 0b11

    if frag_idx == 0b11:
        return decode_heartbeat(pt9)
    if mode_tail == 0b10 and frag_idx in (0, 1, 2):
        return SBAFragment(
            burst_id=(header16 >> 4) & 0xFFF,
            frag_idx=frag_idx,
            burst_len=mode_tail,
            frag_data=pt9[2:],
        )
    if mode_tail == 0b11 and frag_idx in (0, 1):
        return MessageFragment(
            msg_id=(header16 >> 9) & 0x7F,
            chunk_idx=(header16 >> 4) & 0x1F,
            is_last=(frag_idx == 1),
            frag_data=pt9[2:],
        )
    raise ProtocolError(f"Cabecera interna desconocida: 0x{header16:04x}")


class Reassembler:
    """Stateful verifier and out-of-order reassembler for SBA, Messages, and Heartbeats."""

    def __init__(
        self,
        keys: KeyBundle,
        *,
        clock_skew_s: int = 15,
        sba_ttl_s: float = 5.0,
        replay_ttl_s: float = 30.0,
        now_fn: Callable[[], float] | None = None,
    ) -> None:
        self.keys = keys
        self.clock_skew_s = clock_skew_s
        self.sba_ttl_s = sba_ttl_s
        self.replay_ttl_s = replay_ttl_s
        self._now = time.time if now_fn is None else now_fn
        self._sba_pending: dict[tuple[str, int], _PartialSBA] = {}
        self._sba_replay_cache: dict[tuple[int, bytes], float] = {}
        self._msg_pending: dict[tuple[str, int], _PartialMsg] = {}
        self._hb_last_seq: dict[int, int] = {}

    def _prune(self, now: float) -> None:
        self._sba_pending = {
            k: v for k, v in self._sba_pending.items() if now - v.created_at <= self.sba_ttl_s
        }
        self._sba_replay_cache = {
            k: exp for k, exp in self._sba_replay_cache.items() if exp > now
        }
        self._msg_pending = {
            k: v for k, v in self._msg_pending.items() if now - v.created_at <= max(self.sba_ttl_s * 6.0, 30.0)
        }

    def ingest(
        self,
        src_ip: str,
        icmp_bytes: bytes,
        *,
        expected_type: int | None = ICMP_ECHO_REQUEST,
    ) -> tuple[DecryptedPacket, HeartbeatFrame | SBAMessage | ShortMessage | None]:
        """Decrypt an incoming ICMP packet, enforce clock/anti-replay, and reassemble."""
        pkt = decrypt_icmp_packet(self.keys, icmp_bytes, expected_type=expected_type)
        now = self._now()
        self._prune(now)

        if abs(now - pkt.tv_sec) > self.clock_skew_s:
            raise AuthenticationError(
                f"Timestamp fuera de ventana permitida (|now - tv_sec| > {self.clock_skew_s}s)."
            )

        frame = parse_frame(pkt.plaintext9)
        if isinstance(frame, HeartbeatFrame):
            last_seq = self._hb_last_seq.get(frame.node_id)
            if last_seq is not None and frame.monotonic_seq <= last_seq:
                raise AuthenticationError(
                    f"Replay/desfase de Heartbeat nodo {frame.node_id}: seq {frame.monotonic_seq} <= {last_seq}."
                )
            self._hb_last_seq[frame.node_id] = frame.monotonic_seq
            return pkt, frame

        if isinstance(frame, SBAFragment):
            key = (src_ip, frame.burst_id)
            entry = self._sba_pending.setdefault(key, _PartialSBA(created_at=now))
            entry.frags[frame.frag_idx] = frame.frag_data
            entry.tv_sec_by_idx[frame.frag_idx] = pkt.tv_sec
            if len(entry.frags) < 3:
                return pkt, None

            del self._sba_pending[key]
            f1 = entry.frags[0]
            f2 = entry.frags[1]
            f3 = entry.frags[2]
            ts1 = entry.tv_sec_by_idx[0]
            expected_mac = compute_sba_bind_mac(self.keys, frame.burst_id, ts1, f1, f2)
            if not hmac.compare_digest(expected_mac, f3):
                raise AuthenticationError("Burst_Bind_MAC inválido (posible mezcla/splicing de ráfagas).")

            client_id, action_code, target_port, open_ttl = struct.unpack("!HBHH", f1)
            auth_ip = socket.inet_ntoa(f2[:4])
            subsec_nonce = f2[4:7]
            replay_key = (frame.burst_id, subsec_nonce)
            if replay_key in self._sba_replay_cache:
                raise AuthenticationError("Replay de ráfaga SBA detectado en caché anti-replay.")
            self._sba_replay_cache[replay_key] = now + self.replay_ttl_s

            effective_ip = src_ip if auth_ip == "0.0.0.0" else auth_ip
            return pkt, SBAMessage(
                burst_id=frame.burst_id,
                client_id=client_id,
                action_code=action_code,
                target_port=target_port,
                open_ttl=open_ttl,
                authorize_ipv4=effective_ip,
                subsec_nonce=subsec_nonce,
                tv_sec=ts1,
            )

        # MessageFragment
        mkey = (src_ip, frame.msg_id)
        mentry = self._msg_pending.setdefault(mkey, _PartialMsg(created_at=now))
        mentry.chunks[frame.chunk_idx] = frame.frag_data
        if frame.is_last:
            mentry.total_chunks = frame.chunk_idx + 1

        if mentry.total_chunks is None or len(mentry.chunks) < mentry.total_chunks:
            return pkt, None
        if not all(i in mentry.chunks for i in range(mentry.total_chunks)):
            return pkt, None

        total_count = mentry.total_chunks
        stream = b"".join(mentry.chunks[i] for i in range(total_count))
        del self._msg_pending[mkey]
        msg_len = stream[0]
        if msg_len < 1 or msg_len > MAX_MESSAGE_BYTES or 1 + msg_len > len(stream):
            raise ProtocolError("Longitud declarada de mensaje corto inválida.")
        text = stream[1 : 1 + msg_len].decode("utf-8")
        return pkt, ShortMessage(msg_id=frame.msg_id, text=text, packet_count=total_count)

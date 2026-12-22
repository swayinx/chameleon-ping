"""Comprehensive unit tests for Chameleon-Ping protocol, framing, and asymmetric detector."""

from __future__ import annotations

import struct

import pytest

from src.detector import (
    PositionalEntropyDetector,
    check_tv_usec_invariant,
    make_native_linux_ping_payload,
    shannon_entropy,
)
from src.protocol import (
    ACTION_OPEN_TCP,
    ICMP_ECHO_REQUEST,
    AuthenticationError,
    HeartbeatFrame,
    ProtocolError,
    Reassembler,
    SBAMessage,
    ShortMessage,
    build_icmp_packet,
    decode_base32_shaped,
    decode_heartbeat,
    derive_keys,
    encode_base32_shaped,
    encode_heartbeat,
    encode_sba_burst,
    encode_short_message,
    icmp_checksum,
    verify_icmp_checksum,
)


def test_rfc1071_checksum_and_corruption_detection() -> None:
    keys = derive_keys("clave-test-unsa")
    pkt, payload56, _ = build_icmp_packet(keys, b"\x00" * 9, icmp_id=0x1A2B, icmp_seq=1, tv_sec=1795000000)
    assert len(pkt) == 64
    assert len(payload56) == 56
    assert verify_icmp_checksum(pkt)
    assert icmp_checksum(pkt) == 0

    tampered = bytearray(pkt)
    tampered[20] ^= 0x01
    assert not verify_icmp_checksum(bytes(tampered))


def test_base32_0x10_0x2f_bijection_and_bounds() -> None:
    raw = bytes(range(25))
    shaped = encode_base32_shaped(raw)
    assert len(shaped) == 40
    assert all(0x10 <= b <= 0x2F for b in shaped)
    assert decode_base32_shaped(shaped) == raw

    bad = bytearray(shaped)
    bad[0] = 0x30  # collides with tail '0'
    with pytest.raises(ProtocolError):
        decode_base32_shaped(bytes(bad))


def test_aead_rejects_wrong_key_and_aad_tampering() -> None:
    keys = derive_keys("secreto-correcto")
    wrong = derive_keys("secreto-incorrecto")
    now = 1795001000
    pkt, _p56, _ = build_icmp_packet(keys, b"123456789", icmp_id=10, icmp_seq=1, tv_sec=now)

    with pytest.raises(AuthenticationError):
        Reassembler(wrong, now_fn=lambda: float(now)).ingest("10.0.0.2", pkt)

    # Alter tv_sec in AAD and recompute valid ICMP checksum -> AEAD must still reject
    tampered = bytearray(pkt)
    tampered[8:16] = struct.pack("<Q", now + 1)
    tampered[2:4] = b"\x00\x00"
    csum = icmp_checksum(bytes(tampered))
    tampered[2:4] = struct.pack("!H", csum)
    with pytest.raises(AuthenticationError):
        Reassembler(keys, now_fn=lambda: float(now)).ingest("10.0.0.2", bytes(tampered))


def test_sba_burst_out_of_order_anti_replay_and_anti_splicing() -> None:
    keys = derive_keys("sba-key")
    now = 1795002000
    frames, burst_id, ts1 = encode_sba_burst(
        keys,
        client_id=42,
        action_code=ACTION_OPEN_TCP,
        target_port=22,
        open_ttl=60,
        authorize_ipv4="0.0.0.0",
        tv_sec_pkt1=now,
    )
    assert len(frames) == 3
    pkts = [
        build_icmp_packet(keys, frames[i], icmp_id=0x5000, icmp_seq=i + 1, tv_sec=ts1 + i)[0]
        for i in range(3)
    ]

    reasm = Reassembler(keys, now_fn=lambda: float(now + 2))
    # Deliver out of order: 2 -> 0 -> 1
    assert reasm.ingest("192.168.50.2", pkts[2])[1] is None
    assert reasm.ingest("192.168.50.2", pkts[0])[1] is None
    _pkt, msg = reasm.ingest("192.168.50.2", pkts[1])
    assert isinstance(msg, SBAMessage)
    assert msg.burst_id == burst_id
    assert msg.target_port == 22
    assert msg.authorize_ipv4 == "192.168.50.2"

    # Replay same burst -> rejected
    reasm.ingest("192.168.50.2", pkts[0])
    reasm.ingest("192.168.50.2", pkts[1])
    with pytest.raises(AuthenticationError):
        reasm.ingest("192.168.50.2", pkts[2])

    # Splicing mix-and-match: Pkt 0 from burst A, Pkt 1/2 from burst B sharing burst_id
    frames_b, _, _ = encode_sba_burst(
        keys,
        client_id=99,
        action_code=ACTION_OPEN_TCP,
        target_port=445,
        open_ttl=30,
        authorize_ipv4="0.0.0.0",
        tv_sec_pkt1=now + 1,
        burst_id=burst_id,
    )
    pkts_b = [
        build_icmp_packet(keys, frames_b[i], icmp_id=0x5001, icmp_seq=i + 1, tv_sec=now + 1 + i)[0]
        for i in range(3)
    ]
    reasm2 = Reassembler(keys, now_fn=lambda: float(now + 3))
    reasm2.ingest("192.168.50.2", pkts[0])
    reasm2.ingest("192.168.50.2", pkts_b[1])
    with pytest.raises(AuthenticationError):
        reasm2.ingest("192.168.50.2", pkts_b[2])


def test_short_message_four_pings_and_limit() -> None:
    keys = derive_keys("msg-key")
    now = 1795003000
    msg = "hola mensaje de prueba"  # 22 bytes -> 1+22 = 23 -> 4 pings
    frames, _mid = encode_short_message(msg)
    assert len(frames) == 4

    pkts = [build_icmp_packet(keys, f, icmp_id=0x3333, icmp_seq=i + 1, tv_sec=now)[0] for i, f in enumerate(frames)]
    reasm = Reassembler(keys, now_fn=lambda: float(now))
    final = None
    for idx in (3, 1, 0, 2):
        _p, ev = reasm.ingest("192.168.50.2", pkts[idx])
        if ev is not None:
            final = ev
    assert isinstance(final, ShortMessage)
    assert final.text == msg
    assert final.packet_count == 4

    with pytest.raises(ValueError):
        encode_short_message("a" * 141)


def test_heartbeat_layout_and_monotonic_anti_replay() -> None:
    keys = derive_keys("hb-key")
    now = 1795004000
    pt = encode_heartbeat(node_id=7, status_flags=0x05, monotonic_seq=12, config_hash26=0x2ABCDEF)
    decoded = decode_heartbeat(pt)
    assert decoded == HeartbeatFrame(node_id=7, status_flags=0x05, monotonic_seq=12, config_hash26=0x2ABCDEF)

    reasm = Reassembler(keys, now_fn=lambda: float(now))
    p1, _, _ = build_icmp_packet(keys, pt, icmp_id=1, icmp_seq=1, tv_sec=now, icmp_type=ICMP_ECHO_REQUEST)
    assert isinstance(reasm.ingest("10.0.0.5", p1)[1], HeartbeatFrame)
    with pytest.raises(AuthenticationError):
        reasm.ingest("10.0.0.5", p1)


def test_detector_zero_fp_on_linux_ping_and_catches_chameleon() -> None:
    det = PositionalEntropyDetector(window_size=5)
    base_ts = 1795005000

    # Normal Linux 64-bit iputils-ping with jittering tv_usec
    for i in range(20):
        payload = make_native_linux_ping_payload(base_ts + i, (i * 91373 + 12345) % 1_000_000)
        assert check_tv_usec_invariant(payload)
        res = det.observe("192.168.50.10", "192.168.50.1", 0x1111, payload)
        assert res.h_vert_static == 0.0
        assert not res.vert_alert
        assert not res.hybrid_alert

    # Linux ping -p <pattern> also yields 0.000 vertical entropy in 16..47
    for i in range(10):
        payload_p = make_native_linux_ping_payload(base_ts + i, (i * 54321) % 1_000_000, pattern=b"\xca\xfe")
        res_p = det.observe("192.168.50.11", "192.168.50.1", 0x1112, payload_p)
        assert res_p.h_vert_static == 0.0
        assert not res_p.vert_alert

    # Chameleon-Ping evades H_intra but is caught by hybrid (pkt 1) and H_vert (pkt 5)
    keys = derive_keys("det-test")
    for seq in range(1, 8):
        pt = encode_heartbeat(node_id=1, status_flags=0, monotonic_seq=seq, config_hash26=0x1111)
        _icmp, cham_payload, _ = build_icmp_packet(keys, pt, icmp_id=0x7777, icmp_seq=seq, tv_sec=base_ts + seq)
        h_intra = shannon_entropy(cham_payload)
        assert 4.60 <= h_intra <= 5.35
        res_c = det.observe("192.168.50.2", "192.168.50.1", 0x7777, cham_payload)
        assert not res_c.intra_alert
        assert not res_c.tv_usec_ok
        assert res_c.hybrid_alert
        if seq >= 5:
            assert res_c.h_vert_static > 0.50
            assert res_c.vert_alert


def test_network_profile_laptop_nat_blocks_receive() -> None:
    from src.transport import InterfaceInfo, LanHelper

    ifaces = [
        InterfaceInfo(name="eno1", state="DOWN", ipv4=()),
        InterfaceInfo(name="wlo1", state="UP", ipv4=("10.7.135.74/23",)),
    ]
    prof = LanHelper.classify_network_profile(ifaces, "HP")
    assert prof.mode == "nat_client"
    assert not prof.can_receive
    assert prof.can_send
    assert "router NAT" in prof.receive_block_reason
    assert "eno1" in prof.receive_block_reason


def test_network_profile_oracle_vps_allows_receive() -> None:
    from src.transport import InterfaceInfo, LanHelper

    ifaces = [InterfaceInfo(name="ens3", state="UP", ipv4=("10.0.0.195/24",))]
    prof = LanHelper.classify_network_profile(ifaces, "QEMU OracleCloud.com")
    assert prof.mode == "public_server"
    assert prof.can_receive
    assert prof.can_send


def test_network_profile_ethernet_cable_allows_bidirectional() -> None:
    from src.transport import InterfaceInfo, LanHelper

    ifaces = [
        InterfaceInfo(name="eno1", state="UP", ipv4=("192.168.50.1/24",)),
        InterfaceInfo(name="wlo1", state="UP", ipv4=("10.7.135.74/23",)),
    ]
    prof = LanHelper.classify_network_profile(ifaces, "HP")
    assert prof.mode == "cable_lan"
    assert prof.can_receive
    assert prof.can_send
    assert prof.peer_ip == "192.168.50.2"


def test_extract_icmp_from_ethernet_frame() -> None:
    import socket

    from src.transport import extract_icmp_from_ethernet_frame

    eth_hdr = b"\xff" * 6 + b"\x11" * 6 + b"\x08\x00"
    ip_hdr = (
        b"\x45\x00\x00\x54\x00\x01\x00\x00\x40\x01\x00\x00"
        + socket.inet_aton("192.168.50.2")
        + socket.inet_aton("192.168.50.1")
    )
    icmp_64 = b"\x08\x00\x00\x00\x12\x34\x00\x01" + b"\xaa" * 56
    parsed = extract_icmp_from_ethernet_frame(eth_hdr + ip_hdr + icmp_64)
    assert parsed == ("192.168.50.2", "192.168.50.1", icmp_64)

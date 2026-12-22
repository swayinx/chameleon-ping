#!/usr/bin/env bash
set -euo pipefail

# Reproducible Linux network namespaces testbed (pc1 <-> pc2 via veth + optional netem jitter)
ACTION="${1:-up}"

if [[ "${EUID}" -ne 0 ]]; then
    echo "Ejecuta con sudo: sudo $0 [up|down|status]"
    exit 1
fi

case "$ACTION" in
    up)
        ip netns del ns_pc1 2>/dev/null || true
        ip netns del ns_pc2 2>/dev/null || true
        ip netns add ns_pc1
        ip netns add ns_pc2
        ip link add veth_pc1 type veth peer name veth_pc2
        ip link set veth_pc1 netns ns_pc1
        ip link set veth_pc2 netns ns_pc2
        ip netns exec ns_pc1 ip addr add 192.168.50.1/24 dev veth_pc1
        ip netns exec ns_pc2 ip addr add 192.168.50.2/24 dev veth_pc2
        ip netns exec ns_pc1 ip link set lo up
        ip netns exec ns_pc2 ip link set lo up
        ip netns exec ns_pc1 ip link set veth_pc1 up
        ip netns exec ns_pc2 ip link set veth_pc2 up
        tc -n ns_pc1 qdisc replace dev veth_pc1 root netem delay 5ms 2ms
        tc -n ns_pc2 qdisc replace dev veth_pc2 root netem delay 5ms 2ms
        echo "OK: ns_pc1 (192.168.50.1) <-> ns_pc2 (192.168.50.2) listos con netem."
        echo "Ejemplo:"
        echo "  Terminal 1: sudo ip netns exec ns_pc1 ./.venv/bin/python chameleon_ping.py"
        echo "  Terminal 2: sudo ip netns exec ns_pc2 ./.venv/bin/python chameleon_ping.py"
        ;;
    down)
        ip netns del ns_pc1 2>/dev/null || true
        ip netns del ns_pc2 2>/dev/null || true
        echo "Namespaces eliminados."
        ;;
    status)
        ip netns list
        ;;
    *)
        echo "Uso: sudo $0 [up|down|status]"
        exit 1
        ;;
esac

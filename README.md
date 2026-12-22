# Chameleon-Ping

Marco experimental ataque-defensa de **micro-señalización autenticada** sobre **ICMP Echo Request/Reply (RFC 792)** con cifrado autenticado ChaCha20-Poly1305 (RFC 8439), *Entropy Shaping* Base32 (`0x10..0x2f`) en payload fijo de **56 bytes** (`84 B` totales IPv4+ICMP) y detector defensivo por entropía posicional vertical inter-paquete.

Proyecto TIF de Redes y Comunicación (EPCC — UNSA). Ver [CONTEXT.md](./CONTEXT.md) para el contexto técnico completo.

## Escenarios de Prueba

- **Escenario A — Single-Burst Authorization (SBA):** ráfaga de `3 paquetes` (`ping -c 3`, `21 B` de datos + `2 B`/paquete de enlace) para apertura temporal de puertos en firewall con resistencia *out-of-order* y *anti-replay*; evade detectores inter-paquete si la ventana cumple `W > 3`.
- **Escenario B — Heartbeat Criptográfico de Integridad:** `1 paquete` periódico (`9 B` = `72 bits`: `Node_ID`, `Status_Flags`, `Monotonic_Seq`, `Config_Hash26`); evade inspección intra-paquete pero es atrapado determinísticamente al acumular `W` muestras.

## Estructura del Repositorio

- `src/` — Motor de protocolo (`protocol.py`), transporte raw socket (`transport.py`), detector particionado (`detector.py`), CLI (`app.py`) e interfaz TUI (`tui.py`).
- `experiments/` — Scripts de medición (`benchmark.py`) y resultados (`results.json`) para entropía intra-paquete, entropía vertical inter-paquete, curvas de detección según `W` y falsos positivos frente a `iputils-ping`.
- `scripts/` — Utilidades de entorno (`check_env.py`) y demo con network namespaces (`setup_netns_demo.sh`).
- `tests/` — Suite de pruebas unitarias para protocolo, detector, CLI y TUI.
- `docs/` — Diagramas y notas técnicas de soporte.

## Invariantes del Paquete y Detector

- **Payload ICMP exacto (`56 B`):**
  - `0..7` (`8 B`): `tv_sec` UNIX de 64 bits en claro (little-endian).
  - `8..47` (`40 B`): **Zona Chameleon** codificada en Base32 (`0x10..0x2f`, `5 bits/símbolo` = `200 bits` = `9 B` ciphertext útil + `16 B` tag Poly1305; `H_intra ≈ 4.94 b/B`).
  - `48..55` (`8 B`): cola fija `'01234567'` (`0x30..0x37`).
- **Nonce implícito (`12 B`):** `tv_sec [8 B] || ICMP_ID [2 B] || ICMP_Seq [2 B]`.
- **AAD (`24 B`):** `ICMP_Type || ICMP_Code || ICMP_ID || ICMP_Seq || tv_sec || Tail_'01234567' || Proto_Ver`.
- **Transporte:** cadencia `1 pps` con *Strict Echo Mirroring*.
- **Detector defensivo (`0 %` FP):** partición asimétrica con estadístico primario sobre los `32 B` estáticos (`16..47`, donde `iputils-ping` da `0.000 bits` exactos) + invariante auxiliar en `8..15` (`tv_usec < 1,000,000`, bytes `11..15 == 0x00`).

## Inicio Rápido

Requiere Python `>= 3.11` y [`uv`](https://docs.astral.sh/uv/).

```bash
uv sync
uv run pytest
uv run chameleon-ping
```

También se puede ejecutar la verificación de entorno o la demo en namespaces de red:

```bash
uv run python scripts/check_env.py
```

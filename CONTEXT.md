# Chameleon-Ping — Contexto Técnico del Repositorio

Proyecto TIF de Redes y Comunicación (UNSA, entrega: 2026-11-23).
Marco experimental ataque-defensa de **micro-señalización autenticada** sobre **ICMP Echo Request/Reply (RFC 792)** con cifrado autenticado ChaCha20-Poly1305 (RFC 8439), *Entropy Shaping* Base32 (`0x10..0x2f`) en payload fijo de **56 bytes** (`84 B` totales IPv4+ICMP), y contramedida defensiva por entropía posicional vertical inter-paquete.

## Escenarios de Prueba
- **Escenario A — Single-Burst Authorization (SBA):** ráfaga de `3 paquetes` (`ping -c 3`, `21 B` de datos + `2 B`/paquete de enlace) para apertura temporal de puertos en firewall con resistencia *out-of-order* y *anti-replay*; evade detectores inter-paquete si la ventana cumple $W > 3$.
- **Escenario B — Heartbeat Criptográfico de Integridad:** `1 paquete` periódico (`9 B` = `72 bits`: `Node_ID`, `Status_Flags`, `Monotonic_Seq`, `Config_Hash26`); evade inspección intra-paquete pero es atrapado determinísticamente al acumular $W$ muestras.

## Estructura del Repositorio
- `src/` — Motor de protocolo (`protocol.py`), empaquetado Base32 `0x10..0x2f` + AEAD, emisor/receptor raw socket y detector particionado (`app.py`).
- `experiments/` — Scripts de medición ($H_{\text{intra}}$, $\bar{H}_{\text{vert}}^{(16..47)}$, curvas de detección según $W$, `0 %` falsos positivos frente a `iputils-ping`) y generación de gráficas para el paper IEEE.
- `docs/` — Diagramas y notas técnicas de soporte (el paper LaTeX y fichas académicas viven en `Mi_Vault`).

## Invariantes del Paquete y Detector
- **Payload ICMP exacto (`56 B`):**
  - `0..7` (`8 B`): `tv_sec` UNIX de 64 bits en claro (little-endian).
  - `8..47` (`40 B`): **Zona Chameleon** codificada en Base32 (`0x10..0x2f`, `5 bits/símbolo` = `200 bits` = `9 B` ciphertext útil + `16 B` tag Poly1305; $H_{\text{intra}} \approx 4.94\text{ b/B}$).
  - `48..55` (`8 B`): cola fija `'01234567'` (`0x30..0x37`).
- **Nonce implícito (`12 B`):** `tv_sec [8 B] || ICMP_ID [2 B] || ICMP_Seq [2 B]`.
- **AAD (`24 B`):** `ICMP_Type || ICMP_Code || ICMP_ID || ICMP_Seq || tv_sec || Tail_'01234567' || Proto_Ver`.
- **Transporte:** cadencia `1 pps` con *Strict Echo Mirroring*.
- **Detector defensivo (`0 %` FP):** partición asimétrica con estadístico primario $\bar{H}_{\text{vert}}^{(16..47)}$ sobre los `32 B` estáticos (`16..47`, donde `iputils-ping` da `0.000 bits` exactos) + invariante auxiliar en `8..15` (`tv_usec < 1,000,000`, bytes `11..15 == 0x00`).

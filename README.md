# Chameleon-Ping

Marco experimental ataque-defensa de **micro-señalización autenticada** sobre **ICMP Echo Request/Reply (RFC 792)**, con cifrado autenticado **ChaCha20-Poly1305 (RFC 8439)**, *Entropy Shaping* Base32 (`0x10..0x2f`) en payload fijo de **56 bytes** (`84 B` totales IPv4+ICMP) y un detector defensivo por entropía posicional vertical inter-paquete.

## Qué resuelve

Los canales encubiertos tradicionales sobre ICMP suelen delatarse por tamaño anómalo del payload o por alta entropía intra-paquete al enviar datos cifrados. **Chameleon-Ping** modela ambos lados del problema:

- **Lado ofensivo / protocolo:** empaqueta mensajes de control autenticados y cifrados dentro del formato exacto de un `ping` estándar de Linux (`56 B`), manteniendo una entropía intra-paquete similar a la de `iputils-ping` (`H_intra ≈ 4.94 b/B`).
- **Lado defensivo / detección:** demuestra que la inspección por paquete individual no basta frente a *Entropy Shaping*, y propone una partición asimétrica del payload con estadístico de entropía vertical inter-paquete (`H_vert` sobre los bytes `16..47`) más un invariante auxiliar en `tv_usec` (`8..15`), logrando **0 % de falsos positivos** frente a `iputils-ping`.

## Demo

![Demo](docs/demo.png)

## Arquitectura breve

Payload ICMP exacto de `56 bytes` (`84 B` IPv4 + ICMP):

```text
Offset   0..7            8..47                                          48..55
Bytes    [ 8 B ]         [ 40 B — Zona Chameleon (Base32 0x10..0x2f) ]  [ 8 B ]
Campo    tv_sec (LE)     9 B ciphertext + 16 B tag Poly1305 (200 bits)  '01234567'
         (en claro)      H_intra ≈ 4.94 b/B                             (cola fija)
```

- **Nonce implícito (`12 B`):** `tv_sec [8 B] || ICMP_ID [2 B] || ICMP_Seq [2 B]`.
- **AAD (`24 B`):** `ICMP_Type || ICMP_Code || ICMP_ID || ICMP_Seq || tv_sec || Tail_'01234567' || Proto_Ver`.
- **Transporte:** cadencia `1 pps` con *Strict Echo Mirroring*.

### Escenarios y contramedida

- **Escenario A — Single-Burst Authorization (SBA):** ráfaga de `3 paquetes` (`21 B` de datos + `2 B`/paquete de enlace) para apertura temporal de puertos en firewall con resistencia *out-of-order* y *anti-replay*; evade detectores inter-paquete cuando `W > 3`.
- **Escenario B — Heartbeat criptográfico:** `1 paquete` periódico (`9 B` = `72 bits`: `Node_ID`, `Status_Flags`, `Monotonic_Seq`, `Config_Hash26`); evade inspección intra-paquete y es detectado al acumular `W` muestras.
- **Mensajes cortos fragmentados:** envío autenticado de texto breve distribuido en múltiples ICMP Echo con reensamblado *out-of-order*.
- **Detector defensivo particionado (`0 %` FP):** evalúa `H_vert` sobre los `32 B` estáticos (`16..47`, donde `iputils-ping` mantiene `0.000 bits` exactos) junto con la verificación estructural de `tv_usec` (`8..15`: `tv_usec < 1,000,000`, bytes `11..15 == 0x00`).

### Módulos principales

```text
src/protocol.py        Framing de 56 B, Base32 (0x10..0x2f), HKDF + ChaCha20-Poly1305 y reensamblado
src/transport.py       Raw sockets ICMP, sniffer pasivo y gestión de firewall (con modo dry-run)
src/detector.py        Detector de entropía posicional vertical + invariante auxiliar tv_usec
src/app.py             CLI unificada (tui, selftest, listen, send, sba, heartbeat, detect)
src/tui.py             Interfaz interactiva en terminal con Rich
experiments/           Benchmark reproducible (benchmark.py) y resultados (results.json)
scripts/               Verificación de entorno (check_env.py) y demo con network namespaces
tests/                 Suite unitaria con pytest (protocolo, detector, CLI y TUI)
```

## Stack

- **Lenguaje y gestión:** Python `>= 3.11`, [`uv`](https://docs.astral.sh/uv/)
- **Criptografía y red:** `cryptography`, `scapy`, raw sockets ICMP
- **Interfaz y análisis:** `rich`, `numpy`, `matplotlib`
- **Calidad y empaquetado:** `pytest`, `pyinstaller`

## Instalación y uso rápido

```bash
uv sync
uv run chameleon-ping selftest
```

`selftest` corre de extremo a extremo sin privilegios de `root` y valida AEAD, codificación Base32, fragmentación, SBA *out-of-order*, Heartbeat y detector con `0 %` FP.

### Interfaz interactiva (TUI)

```bash
uv run chameleon-ping
# o entrando directo con clave compartida:
uv run chameleon-ping tui --key "<clave-compartida>"
```

### Subcomandos CLI

> Los modos de red (`listen`, `send`, `sba`, `heartbeat`, `detect`) requieren permisos de raw socket (`CAP_NET_RAW` / `sudo`).

```bash
# Receptor headless (modo dry-run por defecto; añade --apply-fw para aplicar reglas)
sudo uv run chameleon-ping listen --key "<clave>" --iface <interfaz>

# Enviar mensaje corto fragmentado
sudo uv run chameleon-ping send <ip-destino> --msg "hola mundo" --key "<clave>"

# Escenario A: ráfaga SBA de 3 paquetes
sudo uv run chameleon-ping sba <ip-destino> --port 22 --ttl 60 --key "<clave>"

# Escenario B: Heartbeat criptográfico periódico
sudo uv run chameleon-ping heartbeat <ip-destino> --key "<clave>" --node-id 7 --count 5

# Detector pasivo por entropía posicional vertical
sudo uv run chameleon-ping detect --iface <interfaz> --window 5
```

### Benchmarks reproducibles

```bash
uv run python experiments/benchmark.py
```

Las gráficas PDF se guardan en `experiments/figures/` y los resultados numéricos en `experiments/results.json`. Para copiarlas opcionalmente a otro directorio, define `CHAMELEON_EXPORT_FIG_DIR`.

## Pruebas

```bash
uv run pytest
uv run chameleon-ping selftest
```

## Contexto y aviso de uso

Proyecto académico de **Redes y Comunicación (EPCC — UNSA)** desarrollado con fines educativos y de investigación defensiva en entornos controlados (por ejemplo, *network namespaces* con `scripts/setup_netns_demo.sh`).

<div align="center">

# Chameleon-Ping

**Micro-señalización autenticada sobre ICMP Echo (RFC 792) con ChaCha20-Poly1305 AEAD, *Entropy Shaping* Base32 y detector defensivo por entropía posicional vertical (`0.0 %` FPR).**

[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](./LICENSE)
[![Ruff](https://img.shields.io/badge/lint-ruff-D7FF64?logo=ruff&logoColor=black)](https://docs.astral.sh/ruff/)
[![Tests: pytest](https://img.shields.io/badge/tests-pytest-0A9EDC?logo=pytest&logoColor=white)](https://docs.pytest.org/)

![Chameleon-Ping Demo](docs/demo.png)

</div>

---

## Qué resuelve

Los canales encubiertos sobre ICMP suelen delatarse por tamaño anómalo del payload o por alta entropía intra-paquete cuando transportan datos cifrados. **Chameleon-Ping** implementa y mide ambos lados del problema:

- **Protocolo ofensivo / micro-señalización:** cifra y autentica mensajes de control dentro de los **56 bytes exactos** de un `ping` estándar de Linux (`84 B` IPv4+ICMP), aplicando *Entropy Shaping* Base32 (`0x10..0x2f`) para imitar la entropía intra-paquete de `iputils-ping` (`100 %` de evasión en banda `[4.60, 5.35] b/B`).
- **Contramedida defensiva:** demuestra que inspeccionar cada paquete de forma aislada no basta (`TPR ≤ 1.0 %`) y propone un detector asimétrico que combina **entropía posicional vertical** (`H_vert` sobre los `32 B` estáticos `16..47`) con el invariante estructural de `tv_usec` en Linux (`8..15`), alcanzando **`100.0 %` TPR híbrido desde el primer paquete** y **`0.0 %` de falsos positivos** frente a `iputils-ping`.

## Arquitectura

### Estructura del payload ICMP (`56 B` exactos)

```text
Offset   0..7            8..47                                          48..55
Bytes    [ 8 B ]         [ 40 B — Zona Chameleon (Base32 0x10..0x2f) ]  [ 8 B ]
Campo    tv_sec (LE)     9 B ciphertext + 16 B tag Poly1305 (200 bits)  '01234567'
         (en claro)      H_intra ≈ 4.95 b/B                             (cola fija)
```

- **KDF y AEAD:** derivación con HKDF-SHA256 + cifrado autenticado ChaCha20-Poly1305 (RFC 8439).
- **Nonce implícito (`12 B`):** `tv_sec [8 B] || ICMP_ID [2 B] || ICMP_Seq [2 B]`.
- **AAD (`24 B`):** `ICMP_Type || ICMP_Code || ICMP_ID || ICMP_Seq || tv_sec || Tail_'01234567' || Proto_Ver`.
- **Transporte:** cadencia `1 pps` con *Strict Echo Mirroring* y verificación *anti-replay*.

### Flujo ataque-defensa

```mermaid
flowchart LR
    A["Emisor (SBA / Heartbeat / Msg)"] -->|"HKDF + ChaCha20-Poly1305"| B["Entropy Shaping Base32 (0x10..0x2f)"]
    B -->|"ICMP Echo Request (56 B)"| C["Red / Interfaz"]
    C --> D["Receptor Autorizado"]
    C --> E["Detector Pasivo"]
    D -->|"Verifica AAD + Poly1305 + Anti-Replay"| F["Firewall (dry-run / TTL)"]
    E -->|"H_vert (16..47) + tv_usec (8..15)"| G["Alerta (0.0% FPR vs iputils-ping)"]
```

### Escenarios implementados

- **Escenario A — Single-Burst Authorization (SBA):** ráfaga de `3 paquetes` (`21 B` útiles + enlace) para apertura temporal de puertos en firewall con soporte *out-of-order* y *anti-replay*; evade detectores puramente verticales cuando `W > 3`.
- **Escenario B — Heartbeat criptográfico:** `1 paquete` periódico (`9 B` = `72 bits`: `Node_ID`, `Status_Flags`, `Monotonic_Seq`, `Config_Hash26`); evade inspección intra-paquete pero cae determinísticamente al acumular `W` muestras.
- **Mensajes cortos fragmentados:** transporte autenticado de texto breve distribuido en múltiples ICMP Echo con reensamblado *out-of-order*.

## Resultados experimentales

Resultados reproducibles generados por `experiments/benchmark.py` (semilla `20261123`, almacenados en [experiments/results.json](experiments/results.json)):

### Evasión frente a inspección intra-paquete

| Perfil de tráfico | `H_intra` media (b/B) | KL media (bits) | Evasión en banda `[4.60, 5.35]` |
| :--- | :---: | :---: | :---: |
| `iputils-ping` (referencia Linux) | `5.26 ± 0.04` | `0.36 ± 0.06` | **`100.0 %`** |
| **Chameleon-Ping (Base32 `0x10..0x2f`)** | **`4.95 ± 0.09`** | **`0.71 ± 0.10`** | **`100.0 %`** |
| Base16 (hexadecimal) | `4.48 ± 0.08` | `1.17 ± 0.08` | `6.0 %` |
| Raw ChaCha20 (sin shaping) | `5.48 ± 0.07` | `3.89 ± 0.27` | `3.9 %` |

### Rendimiento y costo del detector defensivo

- **Falsos positivos (`FPR`):** `0.0 %` frente a `iputils-ping` (`H_vert` = `0.000 bits` exactos en todas las ventanas `W=1..30`).
- **Tasa de detección (`TPR`):** `intra_only ≤ 1.0 %` · `vert_w3 = 100.0 %` desde `N=3` · `vert_w5 = 100.0 %` desde `N=5` · **`hybrid = 100.0 %` desde `N=1`**.
- **Costo computacional:** `96.8 μs/pkt` promedio (`p95: 125.3 μs/pkt`) y `1085 B/flujo` en RAM.

| Entropía intra-paquete | Entropía vertical vs ventana `W` | TPR y costo del detector |
| :---: | :---: | :---: |
| ![Entropía intra-paquete](docs/fig1_intra_entropy.png) | ![Entropía vertical](docs/fig2_vertical_entropy_window.png) | ![TPR y costo](docs/fig3_tpr_and_cost.png) |

## Stack

- **Lenguaje y entorno:** Python `>= 3.11`, [`uv`](https://docs.astral.sh/uv/)
- **Criptografía y red:** `cryptography`, `scapy`, raw sockets ICMP (`AF_INET`/`SOCK_RAW`)
- **UI y métricas:** `rich`, `numpy`, `matplotlib`
- **Calidad y empaquetado:** `pytest`, `ruff`, `pyinstaller`

## Instalación y uso rápido

```bash
git clone https://github.com/swayinx/chameleon-ping.git
cd chameleon-ping
uv sync
uv run chameleon-ping --version
uv run chameleon-ping selftest
```

`selftest` no requiere `root` y valida extremo a extremo AEAD, Base32, fragmentación, SBA *out-of-order*, Heartbeat y el detector `0.0 %` FPR.

### Interfaz interactiva (TUI)

```bash
export CHAMELEON_KEY="tu-clave-compartida"
uv run chameleon-ping
```

> Pasar la clave por `CHAMELEON_KEY` evita exponerla en la lista de procesos (`ps aux`); `--key` sigue disponible por compatibilidad.

### Subcomandos CLI

> Los modos de red (`listen`, `send`, `sba`, `heartbeat`, `detect`) requieren permisos de raw socket (`CAP_NET_RAW` / `sudo`). Usa `sudo -E` para preservar `CHAMELEON_KEY`.

```bash
export CHAMELEON_KEY="tu-clave-compartida"

# Receptor headless (modo dry-run por defecto; añade --apply-fw para abrir puertos reales)
sudo -E uv run chameleon-ping listen --iface <interfaz>

# Enviar mensaje corto fragmentado
sudo -E uv run chameleon-ping send <ip-destino> --msg "hola mundo"

# Escenario A: ráfaga SBA de 3 paquetes
sudo -E uv run chameleon-ping sba <ip-destino> --port 22 --ttl 60

# Escenario B: Heartbeat criptográfico periódico
sudo -E uv run chameleon-ping heartbeat <ip-destino> --node-id 7 --count 5

# Detector pasivo por entropía posicional vertical
sudo uv run chameleon-ping detect --iface <interfaz> --window 5
```

### Benchmarks reproducibles

```bash
uv run python experiments/benchmark.py
```

Guarda los resultados en `experiments/results.json` y las gráficas PDF en `experiments/figures/`. Para exportarlas opcionalmente a otra ruta, define `CHAMELEON_EXPORT_FIG_DIR`.

## Estructura del repositorio

```text
src/protocol.py            Framing de 56 B, Base32 (0x10..0x2f), HKDF + ChaCha20-Poly1305
src/transport.py           Raw sockets ICMP, sniffer pasivo y gestor de firewall (dry-run)
src/detector.py            Detector asimétrico (H_vert 16..47 + invariante tv_usec 8..15)
src/app.py                 CLI unificada (--version, CHAMELEON_KEY, subcomandos)
src/tui.py                 Interfaz interactiva en terminal construida con Rich
experiments/               Benchmark reproducible (benchmark.py) y métricas (results.json)
scripts/                   Preflight de entorno (check_env.py) y demo con network namespaces
tests/                     Pruebas unitarias con pytest
docs/                      Captura TUI y gráficas experimentales en PNG
```

## Pruebas

```bash
uv run --with ruff ruff check src tests experiments scripts chameleon_ping.py
uv run pytest -q
uv run chameleon-ping selftest
```

## Licencia y aviso de uso

Distribuido bajo licencia [MIT](./LICENSE). Proyecto de investigación académica en **Redes y Comunicación (EPCC — UNSA)** diseñado exclusivamente para evaluación defensiva y entornos controlados (por ejemplo, *network namespaces* con `scripts/setup_netns_demo.sh`).

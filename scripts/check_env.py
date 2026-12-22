#!/usr/bin/env python3
"""Preflight checker for Chameleon-Ping dependencies, toolchains, and raw-socket privileges."""

from __future__ import annotations

import argparse
import importlib.util
import os
import shutil
import subprocess
import sys
from dataclasses import dataclass


@dataclass(frozen=True)
class CheckResult:
    """Result of a single environment prerequisite check."""

    name: str
    ok: bool
    detail: str
    remediation: str | None = None
    required: bool = True


def _check_python_version() -> CheckResult:
    ver = sys.version_info
    ok = ver >= (3, 11)
    return CheckResult(
        name="python>=3.11",
        ok=ok,
        detail=f"{ver.major}.{ver.minor}.{ver.micro} ({sys.executable})",
        remediation="Usa `uv python install 3.12 && uv sync`" if not ok else None,
    )


def _check_python_pkg(pkg: str, *, required: bool = True) -> CheckResult:
    found = importlib.util.find_spec(pkg) is not None
    return CheckResult(
        name=f"py:{pkg}",
        ok=found,
        detail="disponible" if found else "no instalado en el intérprete actual",
        remediation="Ejecuta `uv sync --dev` en ~/Projects/chameleon-ping" if not found else None,
        required=required,
    )


def _check_binary(cmd: str, hint: str, *, required: bool = False) -> CheckResult:
    path = shutil.which(cmd)
    return CheckResult(
        name=f"bin:{cmd}",
        ok=path is not None,
        detail=path if path else "no encontrado en PATH",
        remediation=hint if path is None else None,
        required=required,
    )


def _check_raw_socket_privilege() -> CheckResult:
    if os.geteuid() == 0:
        return CheckResult(name="raw-socket", ok=True, detail="ejecutando como root (euid=0)", required=False)

    exe = os.path.realpath(sys.executable)
    getcap = shutil.which("getcap")
    if getcap:
        proc = subprocess.run([getcap, exe], capture_output=True, text=True, check=False)
        if "cap_net_raw" in proc.stdout:
            return CheckResult(name="raw-socket", ok=True, detail=proc.stdout.strip(), required=False)

    return CheckResult(
        name="raw-socket",
        ok=False,
        detail="sin root ni CAP_NET_RAW (necesario solo en Fase 3 para ICMP real)",
        remediation=f"Usa `sudo .venv/bin/python ...` o `sudo setcap cap_net_raw+ep {exe}`",
        required=False,
    )


def run_checks(mode: str) -> list[CheckResult]:
    """Run environment checks tailored to the chosen core implementation mode."""
    results = [
        _check_python_version(),
        _check_binary("uv", "Instala uv con `sudo pacman -S uv`", required=True),
        _check_python_pkg("cryptography", required=True),
        _check_python_pkg("numpy", required=True),
        _check_python_pkg("matplotlib", required=True),
        _check_python_pkg("scapy", required=False),
        _check_python_pkg("pytest", required=True),
        _check_binary("gcc", "Instala gcc con `sudo pacman -S gcc`", required=(mode == "c")),
        _check_binary(
            "rustc",
            "Instala Rust con `sudo pacman -S rustup && rustup default stable`",
            required=(mode == "rust"),
        ),
        _check_binary(
            "cargo",
            "Instala Rust con `sudo pacman -S rustup && rustup default stable`",
            required=(mode == "rust"),
        ),
        _check_binary("tcpdump", "Instala tcpdump con `sudo pacman -S tcpdump`", required=False),
        _check_binary("tectonic", "Instala tectonic para compilar el paper IEEE", required=False),
        _check_raw_socket_privilege(),
    ]
    return results


def ensure_env(mode: str = "auto") -> bool:
    """Print structured diagnostics and return True if all required checks for mode pass."""
    results = run_checks(mode)
    missing_required = [r for r in results if r.required and not r.ok]

    for item in results:
        tag = "OK" if item.ok else ("FAIL" if item.required else "WARN")
        print(f"[{tag:4}] {item.name:<18} {item.detail}")
        if not item.ok and item.remediation:
            print(f"       -> {item.remediation}")

    if missing_required:
        names = ", ".join(r.name for r in missing_required)
        print(f"\nPreflight incompleto ({mode}): faltan requisitos obligatorios -> {names}")
        return False

    print(f"\nPreflight OK (modo={mode}).")
    return True


def main() -> int:
    parser = argparse.ArgumentParser(description="Verifica dependencias de Chameleon-Ping.")
    parser.add_argument(
        "--mode",
        choices=("auto", "python", "c", "rust"),
        default="auto",
        help="Modo del motor de protocolo a validar.",
    )
    args = parser.parse_args()
    return 0 if ensure_env(args.mode) else 1


if __name__ == "__main__":
    raise SystemExit(main())

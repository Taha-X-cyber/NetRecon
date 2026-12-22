"""Structured JSON report creation."""

import json
from datetime import datetime, timezone
from pathlib import Path

from . import __version__


def build_report(target: str, addresses: list[str], port_results: list[dict],
                 timeout: float, workers: int, subdomains: dict | None = None,
                 tls: dict | None = None, web: dict | None = None) -> dict:
    states = [item["state"] for item in port_results]
    return {
        "tool": "NetRecon",
        "version": __version__,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "target": target,
        "resolved_addresses": addresses,
        "scan_configuration": {
            "method": "TCP connect",
            "timeout_seconds": timeout,
            "workers": workers,
        },
        "summary": {
            "ports_checked": len(port_results),
            "open": states.count("open"),
            "closed": states.count("closed"),
            "timeout": states.count("timeout"),
            "errors": states.count("error"),
        },
        "ports": port_results,
        "subdomain_enumeration": subdomains,
        "tls_certificate": tls,
        "web_analysis": web,
    }


def save_report(report: dict, output: str | Path) -> Path:
    path = Path(output).expanduser()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(report, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    return path

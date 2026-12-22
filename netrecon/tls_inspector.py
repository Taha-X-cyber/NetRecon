"""TLS certificate inspection using the platform trust store."""

import socket
import ssl
from datetime import datetime, timezone


def inspect_certificate(hostname: str, port: int = 443, timeout: float = 4.0) -> dict:
    result = {
        "hostname": hostname,
        "port": port,
        "checked": False,
        "subject": None,
        "issuer": None,
        "not_before": None,
        "not_after": None,
        "subject_alt_names": [],
        "error": None,
        "tls_version": None,
        "cipher": None,
    }
    try:
        context = ssl.create_default_context()
        with socket.create_connection((hostname, port), timeout=timeout) as raw:
            with context.wrap_socket(raw, server_hostname=hostname) as tls:
                cert = tls.getpeercert()
                result.update({
                    "checked": True,
                    "subject": dict(x[0] for x in cert.get("subject", [])),
                    "issuer": dict(x[0] for x in cert.get("issuer", [])),
                    "not_before": cert.get("notBefore"),
                    "not_after": cert.get("notAfter"),
                    "subject_alt_names": [
                        value for kind, value in cert.get("subjectAltName", [])
                        if kind == "DNS"
                    ],
                    "tls_version": tls.version(),
                    "cipher": tls.cipher()[0] if tls.cipher() else None,
                })
    except (OSError, ssl.SSLError, ValueError) as exc:
        result["error"] = str(exc)
    return result

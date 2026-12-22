"""Bounded TCP connect scanning and basic service banner collection."""

import errno
import socket
import ssl
from concurrent.futures import ThreadPoolExecutor, as_completed

from .config import DEFAULT_TIMEOUT, DEFAULT_WORKERS, MAX_WORKERS, SERVICE_NAMES, USER_AGENT


def _socket_address(address: str, port: int):
    return (address, port, 0, 0) if ":" in address else (address, port)


def scan_one(address: str, port: int, timeout: float = DEFAULT_TIMEOUT) -> dict:
    """Check a single TCP port. A timeout is not automatically called filtered."""
    result = {
        "address": address,
        "port": port,
        "protocol": "tcp",
        "service": SERVICE_NAMES.get(port, "unknown"),
        "state": "unknown",
        "banner": None,
    }
    family = socket.AF_INET6 if ":" in address else socket.AF_INET

    try:
        with socket.socket(family, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            code = sock.connect_ex(_socket_address(address, port))
        if code == 0:
            result["state"] = "open"
        elif code == errno.ECONNREFUSED:
            result["state"] = "closed"
        elif code in (errno.ETIMEDOUT,):
            result["state"] = "timeout"
        else:
            result["state"] = "error"
            result["error_code"] = code
    except socket.timeout:
        result["state"] = "timeout"
    except OSError as exc:
        result["state"] = "error"
        result["error"] = str(exc)
    return result


def grab_banner(address: str, port: int, timeout: float = 3.0,
                server_hostname: str | None = None) -> str | None:
    """Attempt a short, non-invasive greeting/HTTP HEAD banner read."""
    raw = None
    try:
        family = socket.AF_INET6 if ":" in address else socket.AF_INET
        raw = socket.socket(family, socket.SOCK_STREAM)
        raw.settimeout(timeout)
        raw.connect(_socket_address(address, port))

        sock = raw
        if port in (443, 465, 636, 993, 995, 8443):
            context = ssl.create_default_context()
            sock = context.wrap_socket(
                raw, server_hostname=server_hostname or address
            )

        if port in (80, 443, 8080, 8443):
            raw_host = server_hostname or address
            host = f"[{raw_host}]" if ":" in raw_host and not raw_host.startswith("[") else raw_host
            request = (
                f"HEAD / HTTP/1.0\r\nHost: {host}\r\n"
                f"User-Agent: {USER_AGENT}\r\nConnection: close\r\n\r\n"
            )
            sock.sendall(request.encode("ascii", errors="ignore"))

        data = sock.recv(1024)
        text = data.decode("utf-8", errors="replace").strip()
        return text[:500] if text else None
    except (OSError, ssl.SSLError, socket.timeout):
        return None
    finally:
        if raw is not None:
            try:
                raw.close()
            except OSError:
                pass


def scan_tcp(addresses: list[str], ports: list[int],
             timeout: float = DEFAULT_TIMEOUT, workers: int = DEFAULT_WORKERS,
             grab_banners: bool = True, hostnames: dict[str, str] | None = None) -> list[dict]:
    """Scan requested TCP ports with bounded concurrency."""
    if not 0.2 <= timeout <= 10:
        raise ValueError("Timeout must be between 0.2 and 10 seconds.")
    if not 1 <= workers <= MAX_WORKERS:
        raise ValueError(f"Workers must be between 1 and {MAX_WORKERS}.")

    jobs = []
    results = []
    with ThreadPoolExecutor(max_workers=workers) as executor:
        for address in addresses:
            for port in ports:
                jobs.append(executor.submit(scan_one, address, port, timeout))
        for future in as_completed(jobs):
            results.append(future.result())

    results.sort(key=lambda item: (item["address"], item["port"]))
    if grab_banners:
        for item in results:
            if item["state"] == "open":
                hostname = (hostnames or {}).get(item["address"])
                item["banner"] = grab_banner(
                    item["address"], item["port"],
                    timeout=min(timeout + 1, 4), server_hostname=hostname
                )
    return results

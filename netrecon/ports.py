"""Port-list parsing helpers."""

import argparse
from .config import MAX_PORTS_PER_RUN


def parse_ports(value: str) -> list[int]:
    """Parse comma-separated ports and ranges."""
    ports = set()
    try:
        for token in value.split(","):
            token = token.strip()
            if not token:
                raise ValueError
            if "-" in token:
                start_text, end_text = token.split("-", 1)
                start, end = int(start_text), int(end_text)
                if start > end:
                    raise ValueError
                ports.update(range(start, end + 1))
            else:
                ports.add(int(token))
    except ValueError as exc:
        raise argparse.ArgumentTypeError(
            "Use a format such as 22,80,443,8000-8010."
        ) from exc

    if not ports or any(p < 1 or p > 65535 for p in ports):
        raise argparse.ArgumentTypeError("Ports must be between 1 and 65535.")
    if len(ports) > MAX_PORTS_PER_RUN:
        raise argparse.ArgumentTypeError(
            f"No more than {MAX_PORTS_PER_RUN} ports may be scanned per run."
        )
    return sorted(ports)

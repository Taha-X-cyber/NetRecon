"""DNS-based subdomain discovery with basic wildcard awareness."""

import secrets
import socket
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

from .config import DEFAULT_WORKERS, MAX_SUBDOMAINS


def load_wordlist(path: str | Path) -> list[str]:
    wordlist_path = Path(path)
    if not wordlist_path.is_file():
        raise FileNotFoundError(f"Wordlist not found: {wordlist_path}")
    words = []
    for line in wordlist_path.read_text(encoding="utf-8", errors="ignore").splitlines():
        word = line.strip().lower()
        if word and not word.startswith("#") and word not in words:
            words.append(word)
    return words[:MAX_SUBDOMAINS]


def _resolve(name: str) -> list[str]:
    try:
        return sorted({item[4][0] for item in socket.getaddrinfo(
            name, None, type=socket.SOCK_STREAM
        )})
    except socket.gaierror:
        return []


def enumerate_subdomains(domain: str, wordlist: str | Path,
                         workers: int = DEFAULT_WORKERS) -> dict:
    """Resolve candidate names; report possible wildcard DNS separately."""
    if not 1 <= workers <= 20:
        raise ValueError("Subdomain workers must be between 1 and 20.")

    words = load_wordlist(wordlist)
    random_name = f"nr-{secrets.token_hex(6)}.{domain}"
    wildcard_ips = _resolve(random_name)
    wildcard_detected = bool(wildcard_ips)

    found = []
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {
            pool.submit(_resolve, f"{word}.{domain}"): word
            for word in words
        }
        for future in as_completed(futures):
            word = futures[future]
            addresses = future.result()
            if addresses:
                found.append({
                    "hostname": f"{word}.{domain}",
                    "addresses": addresses,
                    "possible_wildcard_match": bool(
                        wildcard_detected and set(addresses).issubset(set(wildcard_ips))
                    ),
                })

    found.sort(key=lambda item: item["hostname"])
    return {
        "domain": domain,
        "wordlist_entries": len(words),
        "wildcard_dns_detected": wildcard_detected,
        "wildcard_probe_addresses": wildcard_ips,
        "discovered": found,
    }

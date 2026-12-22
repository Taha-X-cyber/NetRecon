"""NetRecon command-line interface."""

import argparse
import ipaddress
import sys

from . import __version__
from .config import DEFAULT_PORTS, DEFAULT_TIMEOUT, DEFAULT_WORKERS
from .ports import parse_ports
from .reporter import build_report, save_report
from .scanner import scan_tcp
from .subdomains import enumerate_subdomains
from .targets import normalize_target, resolve_target
from .tls_inspector import inspect_certificate
from .web_analyzer import inspect_web_target


def _is_ip_address(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def create_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="netrecon",
        description="NetRecon - Network & Web Reconnaissance",
        epilog="Use only against systems you own or are explicitly authorized to test.",
    )
    parser.add_argument("target", help="Hostname, domain, or IP address")
    parser.add_argument("-p", "--ports", type=parse_ports,
                        help="TCP ports/ranges, e.g. 22,80,443,8000-8010")
    parser.add_argument("-o", "--output", default="reports/netrecon-report.json",
                        help="JSON report path")
    parser.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT)
    parser.add_argument("--workers", type=int, default=DEFAULT_WORKERS)
    parser.add_argument("--no-banners", action="store_true",
                        help="Skip banner collection on open TCP ports")
    parser.add_argument("--subdomains", action="store_true",
                        help="Run DNS-based subdomain discovery")
    parser.add_argument("--wordlist", default="wordlists/subdomains.txt",
                        help="Subdomain wordlist path")
    parser.add_argument("--no-web", action="store_true",
                        help="Skip HTTP(S) metadata and public-file checks")
    parser.add_argument("--no-tls", action="store_true",
                        help="Skip TLS certificate inspection")
    parser.add_argument("--no-port-scan", action="store_true",
                        help="Skip TCP port checks")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = create_parser().parse_args(argv)
    try:
        target = normalize_target(args.target)
        is_ip = _is_ip_address(target)
        addresses = resolve_target(target)
        ports = args.ports or DEFAULT_PORTS
        print(f"NetRecon v{__version__}")
        print(f"Target: {target}")
        print(f"Resolved addresses: {', '.join(addresses)}")

        port_results = []
        if not args.no_port_scan:
            print(f"TCP scan: {len(ports)} ports, {args.workers} workers")
            port_results = scan_tcp(
                addresses, ports, args.timeout, args.workers,
                grab_banners=not args.no_banners,
                hostnames={address: target for address in addresses},
            )
            for item in port_results:
                if item["state"] == "open":
                    print(f"[OPEN] {item['address']}:{item['port']}/tcp "
                          f"({item['service']})")
                    if item["banner"]:
                        print("       " + item["banner"].splitlines()[0][:160])

        subdomains = None
        if args.subdomains and not is_ip:
            print("Subdomain discovery...")
            subdomains = enumerate_subdomains(target, args.wordlist, args.workers)
            print(f"Resolved candidates: {len(subdomains['discovered'])}")

        tls = None
        if not args.no_tls and not is_ip:
            print("TLS certificate inspection...")
            tls = inspect_certificate(target)

        web = None
        if not args.no_web:
            print("HTTP(S) metadata checks...")
            web = inspect_web_target(target, args.timeout + 2)

        report = build_report(
            target, addresses, port_results, args.timeout, args.workers,
            subdomains=subdomains, tls=tls, web=web,
        )
        output = save_report(report, args.output)
        print(
            "Summary: "
            f"{report['summary']['open']} open, "
            f"{report['summary']['closed']} closed, "
            f"{report['summary']['timeout']} timeout, "
            f"{report['summary']['errors']} errors"
        )
        print(f"Report saved: {output}")
        return 0
    except (ValueError, OSError, FileNotFoundError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())

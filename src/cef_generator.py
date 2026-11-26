"""Synthetic Check Point CEF log generator for AMA/Syslog ingestion validation."""

from __future__ import annotations

import argparse
import random
import socket
import time
from datetime import datetime, timezone

SCENARIOS: dict[str, list[dict[str, str]]] = {
    "ips": [
        {
            "signature_id": "IPS-1001",
            "name": "Suspicious PowerShell User-Agent Observed",
            "severity": "7",
            "act": "Detect",
            "proto": "TCP",
            "dpt": "443",
        },
        {
            "signature_id": "IPS-1002",
            "name": "Command Injection Attempt in HTTP Header",
            "severity": "8",
            "act": "Prevent",
            "proto": "TCP",
            "dpt": "8080",
        },
    ],
    "av": [
        {
            "signature_id": "AV-2001",
            "name": "Heuristic Trojan Downloader Blocked",
            "severity": "8",
            "act": "Prevent",
            "proto": "TCP",
            "dpt": "80",
        },
    ],
    "url": [
        {
            "signature_id": "URLF-3001",
            "name": "Connection to Newly Registered Domain",
            "severity": "5",
            "act": "Detect",
            "proto": "TCP",
            "dpt": "443",
        },
    ],
}

SAMPLE_SRC_IPS = ["10.20.1.15", "10.20.2.42", "10.20.3.88"]
SAMPLE_DST_IPS = ["198.51.100.74", "203.0.113.19", "192.0.2.55"]


def build_cef_event(scenario: str = "all", rng: random.Random | None = None) -> str:
    """Construct a single RFC-compliant CEF syslog line using synthetic test indicators."""
    rand = rng or random.Random()
    if scenario == "all":
        pool = [item for items in SCENARIOS.values() for item in items]
    elif scenario in SCENARIOS:
        pool = SCENARIOS[scenario]
    else:
        raise ValueError(f"Unsupported scenario: {scenario}")

    template = rand.choice(pool)
    src = rand.choice(SAMPLE_SRC_IPS)
    dst = rand.choice(SAMPLE_DST_IPS)
    spt = rand.randint(49152, 65000)
    ts = datetime.now(timezone.utc).strftime("%b %d %H:%M:%S")

    return (
        f"<166>{ts} fw-poc-gateway CEF:0|Check Point|VPN-1 & FireWall-1|R81.20|"
        f"{template['signature_id']}|{template['name']}|{template['severity']}|"
        f"act={template['act']} src={src} dst={dst} spt={spt} dpt={template['dpt']} proto={template['proto']}"
    )


def send_cef_events(
    dest: str,
    port: int,
    count: int,
    eps: float,
    scenario: str,
    dry_run: bool,
) -> list[str]:
    """Generate and optionally transmit synthetic CEF syslog messages over UDP."""
    emitted: list[str] = []
    delay = 1.0 / eps if eps > 0 else 0.0
    sock = None if dry_run else socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

    try:
        for idx in range(count):
            line = build_cef_event(scenario=scenario)
            emitted.append(line)
            if dry_run:
                print(line)
            else:
                assert sock is not None
                sock.sendto(line.encode("utf-8"), (dest, port))
            if delay > 0 and idx < count - 1:
                time.sleep(delay)
    finally:
        if sock is not None:
            sock.close()

    return emitted


def main() -> int:
    parser = argparse.ArgumentParser(description="Emit synthetic Check Point CEF logs for AMA pipeline tests.")
    parser.add_argument("--dest", default="127.0.0.1", help="Target syslog/rsyslog IP (default: 127.0.0.1).")
    parser.add_argument("--port", type=int, default=514, help="Target UDP syslog port (default: 514).")
    parser.add_argument("--scenario", choices=["all", "ips", "av", "url"], default="all", help="CEF blade scenario.")
    parser.add_argument("--count", type=int, default=10, help="Number of CEF messages to generate.")
    parser.add_argument("--eps", type=float, default=5.0, help="Events per second rate when transmitting.")
    parser.add_argument("--dry-run", action="store_true", help="Print CEF lines to stdout without sending UDP packets.")
    args = parser.parse_args()

    send_cef_events(
        dest=args.dest,
        port=args.port,
        count=args.count,
        eps=args.eps,
        scenario=args.scenario,
        dry_run=args.dry_run,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

"""Generate a small office network's flow records, with labelled attacks.

Each row is one connection (a "flow"), the way a firewall or Zeek would log it.
Normal traffic includes things that look suspicious but are not, such as a
software updater that checks in on a timer, so detectors can make honest
mistakes.
"""

from __future__ import annotations

import csv
import sys
import math
import random
import string
from dataclasses import dataclass, asdict

FIELDS = [
    "ts", "src_ip", "dst_ip", "dst_port", "proto", "bytes_out", "bytes_in",
    "packets", "duration", "query", "label", "technique",
]

DNS_SERVER = "10.0.0.1"
WORKSTATIONS = [f"10.0.0.{i}" for i in range(10, 40)]
SERVERS = {"file": "10.0.1.5", "web": "10.0.1.10", "ssh": "10.0.1.20"}
POPULAR_SITES = [f"203.0.113.{i}" for i in range(1, 60)]
RARE_SITES = [f"198.51.100.{i}" for i in range(1, 200)]
# Attacker infrastructure: addresses no normal user ever visits.
ATTACKER_SITES = [f"198.51.100.{i}" for i in range(200, 255)]
UPDATE_SERVER = "192.0.2.50"
COMMON_DOMAINS = [
    "moe.edu.sg", "google.com", "youtube.com", "github.com", "wikipedia.org",
    "straitstimes.com", "microsoft.com", "apple.com", "zoom.us", "canva.com",
    "notion.so", "spotify.com", "instagram.com", "openai.com", "gov.sg",
]


@dataclass
class Flow:
    ts: float
    src_ip: str
    dst_ip: str
    dst_port: int
    proto: str
    bytes_out: int
    bytes_in: int
    packets: int
    duration: float
    query: str = ""
    label: str = "normal"
    technique: str = ""


def _lognormal(rng: random.Random, median: float, spread: float) -> int:
    return max(40, int(rng.lognormvariate(math.log(median), spread)))


def _normal_traffic(rng: random.Random, start: float, hours: float) -> list[Flow]:
    flows: list[Flow] = []
    end = start + hours * 3600
    for host in WORKSTATIONS:
        t = start + rng.uniform(0, 120)
        busy = rng.uniform(0.5, 1.5)  # some people browse more than others
        while t < end:
            kind = rng.random()
            if kind < 0.55:  # web browsing
                site = rng.choice(POPULAR_SITES) if rng.random() < 0.9 else rng.choice(RARE_SITES)
                port = 443 if rng.random() < 0.92 else 80
                out = _lognormal(rng, 900, 0.8)
                flows.append(Flow(t, host, site, port, "tcp", out, _lognormal(rng, 40_000, 1.3),
                                  rng.randint(8, 120), round(rng.uniform(0.2, 30), 2)))
            elif kind < 0.80:  # DNS lookups
                domain = rng.choice(COMMON_DOMAINS)
                sub = rng.choice(["", "www.", "api.", "mail.", "cdn.", "login."])
                flows.append(Flow(t, host, DNS_SERVER, 53, "udp", rng.randint(60, 90),
                                  rng.randint(90, 300), 2, 0.01, sub + domain))
            elif kind < 0.92:  # file server
                flows.append(Flow(t, host, SERVERS["file"], 445, "tcp", _lognormal(rng, 3000, 1.0),
                                  _lognormal(rng, 60_000, 1.5), rng.randint(10, 200),
                                  round(rng.uniform(0.5, 60), 2)))
            else:  # intranet
                flows.append(Flow(t, host, SERVERS["web"], 443, "tcp", _lognormal(rng, 700, 0.6),
                                  _lognormal(rng, 15_000, 1.0), rng.randint(6, 60),
                                  round(rng.uniform(0.1, 5), 2)))
            t += rng.expovariate(busy / 25)

        # A legitimate updater checks in every 10 minutes. It is periodic like
        # malware beaconing, which is exactly why it is here.
        if rng.random() < 0.4:
            t = start + rng.uniform(0, 600)
            while t < end:
                flows.append(Flow(t, host, UPDATE_SERVER, 443, "tcp", rng.randint(400, 600),
                                  rng.randint(1500, 2500), 12, round(rng.uniform(0.2, 0.6), 2)))
                t += 600 + rng.uniform(-5, 5)

    # The IT admin logs in to the SSH server a few times, sometimes mistyping.
    admin = WORKSTATIONS[0]
    for _ in range(int(hours * 2)):
        t = rng.uniform(start, end)
        for _ in range(rng.choice([1, 1, 1, 2, 3])):
            flows.append(Flow(t, admin, SERVERS["ssh"], 22, "tcp", _lognormal(rng, 4000, 0.8),
                              _lognormal(rng, 8000, 0.8), rng.randint(20, 300),
                              round(rng.uniform(5, 900), 1)))
            t += rng.uniform(3, 20)
    return flows


# ---------------------------------------------------------------- attacks

def port_scan(rng: random.Random, t: float) -> list[Flow]:
    """T1046 Network Service Discovery: one host probes many ports."""
    src = rng.choice(WORKSTATIONS)
    targets = rng.sample(list(SERVERS.values()), k=rng.randint(1, 3))
    ports = rng.sample(range(1, 10_000), k=rng.randint(80, 300))
    flows = []
    for dst in targets:
        for p in ports:
            t += rng.uniform(0.01, 0.4)
            answered = rng.random() < 0.03
            flows.append(Flow(t, src, dst, p, "tcp", 60, 60 if answered else 0, 2 if answered else 1,
                              0.0, label="attack", technique="T1046"))
    return flows


def ssh_brute_force(rng: random.Random, t: float) -> list[Flow]:
    """T1110.001 Password Guessing against the SSH server."""
    src = rng.choice(WORKSTATIONS[1:])
    flows = []
    for _ in range(rng.randint(40, 250)):
        t += rng.uniform(0.5, 4)
        flows.append(Flow(t, src, SERVERS["ssh"], 22, "tcp", rng.randint(1200, 1800),
                          rng.randint(1500, 2200), rng.randint(14, 22), round(rng.uniform(1, 3), 2),
                          label="attack", technique="T1110.001"))
    return flows


def c2_beacon(rng: random.Random, t: float, hours: float) -> list[Flow]:
    """T1071.001 Web Protocols: malware checks in with its controller on a timer."""
    src = rng.choice(WORKSTATIONS)
    dst = rng.choice(ATTACKER_SITES)
    period = rng.choice([30, 60, 90, 120])
    jitter = rng.uniform(0.02, 0.2) * period
    end = t + hours * 3600
    flows = []
    while t < end:
        t += period + rng.uniform(-jitter, jitter)
        flows.append(Flow(t, src, dst, 443, "tcp", rng.randint(200, 350), rng.randint(150, 400),
                          8, round(rng.uniform(0.1, 0.4), 2), label="attack", technique="T1071.001"))
    return flows


def _random_label(rng: random.Random, n: int) -> str:
    alphabet = string.ascii_lowercase + string.digits
    return "".join(rng.choice(alphabet) for _ in range(n))


def dns_tunnel(rng: random.Random, t: float) -> list[Flow]:
    """T1071.004 DNS: data smuggled out inside long, random-looking lookups."""
    src = rng.choice(WORKSTATIONS)
    domain = _random_label(rng, 8) + ".net"
    flows = []
    for _ in range(rng.randint(150, 500)):
        t += rng.uniform(0.2, 2)
        q = ".".join(_random_label(rng, rng.randint(30, 60)) for _ in range(rng.randint(1, 2)))
        flows.append(Flow(t, src, DNS_SERVER, 53, "udp", rng.randint(120, 220), rng.randint(90, 160),
                          2, 0.01, f"{q}.{domain}", label="attack", technique="T1071.004"))
    return flows


def exfiltration(rng: random.Random, t: float) -> list[Flow]:
    """T1048 Exfiltration Over Alternative Protocol: big uploads to a stranger."""
    src = rng.choice(WORKSTATIONS)
    dst = rng.choice(ATTACKER_SITES)
    port = rng.choice([21, 22, 8443, 9001])
    flows = []
    for _ in range(rng.randint(3, 12)):
        t += rng.uniform(5, 60)
        flows.append(Flow(t, src, dst, port, "tcp", _lognormal(rng, 40_000_000, 0.6),
                          rng.randint(2000, 20_000), rng.randint(20_000, 60_000),
                          round(rng.uniform(60, 600), 1), label="attack", technique="T1048"))
    return flows


ATTACKS = {
    "T1046": port_scan,
    "T1110.001": ssh_brute_force,
    "T1071.004": dns_tunnel,
    "T1048": exfiltration,
}


def simulate(seed: int = 7, hours: float = 8.0, attacks_per_kind: int = 3,
             kinds: list[str] | None = None) -> list[Flow]:
    """Simulate a working day. ``kinds`` limits which attacks appear."""
    rng = random.Random(seed)
    start = 1_798_675_200.0 + seed * 86_400  # a weekday in 2027, one day per seed
    flows = _normal_traffic(rng, start, hours)
    kinds = kinds if kinds is not None else list(ATTACKS) + ["T1071.001"]
    for kind in kinds:
        for _ in range(attacks_per_kind):
            t = rng.uniform(start, start + hours * 3600 * 0.8)
            if kind == "T1071.001":
                flows += c2_beacon(rng, t, hours=rng.uniform(0.5, 1.5))
            else:
                flows += ATTACKS[kind](rng, t)
    flows.sort(key=lambda f: f.ts)
    return flows


def write_csv(flows: list[Flow], path: str) -> None:
    with open(path, "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=FIELDS)
        w.writeheader()
        for f in flows:
            w.writerow(asdict(f))


def read_csv(path: str) -> list[Flow]:
    """Rows that cannot be read are skipped and counted, so one bad line cannot stop the scan."""
    out, skipped = [], 0
    with open(path, newline="", encoding="utf-8", errors="replace") as fh:
        reader = csv.DictReader(fh)
        while True:
            try:
                row = next(reader, None)
                if row is None:
                    break
                out.append(Flow(
                    ts=float(row["ts"]), src_ip=row["src_ip"], dst_ip=row["dst_ip"],
                    dst_port=int(row["dst_port"]), proto=row["proto"],
                    bytes_out=int(row["bytes_out"]), bytes_in=int(row["bytes_in"]),
                    packets=int(row["packets"]), duration=float(row["duration"]),
                    query=row.get("query", "") or "", label=row.get("label", "normal") or "normal",
                    technique=row.get("technique", "") or "",
                ))
            except (csv.Error, KeyError, TypeError, ValueError):
                skipped += 1
    if skipped:
        print(f"note: {path}: {skipped} rows could not be read", file=sys.stderr)
    return out

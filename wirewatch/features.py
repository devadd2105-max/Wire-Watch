"""Turn raw flows into one row of numbers per host per time window.

A single connection rarely looks malicious. A host's behaviour over five
minutes often does: a scan touches hundreds of ports, a beacon calls the same
stranger on a steady clock, a DNS tunnel asks for long random names.
"""

from __future__ import annotations

import bisect
import ipaddress
import math
import statistics
from collections import Counter, defaultdict

from .simulate import Flow

WINDOW_SECONDS = 300
BEACON_CV = 0.25           # gap variation at or below this counts as a steady clock

FEATURES = [
    "n_flows", "n_dst", "n_ports", "frac_unanswered", "mean_bytes_out",
    "max_bytes_out", "log_total_bytes_out", "out_in_ratio", "frac_external",
    "n_dns", "mean_query_len", "max_query_entropy", "top_dst_share",
    "min_dst_cv", "periodic_dst_prevalence", "frac_port_22",
]


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    n = len(text)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


INTERNAL_NETS = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]


def _is_external(ip: str) -> bool:
    """True for anything outside the office's own address ranges.

    The simulator uses the documentation ranges (192.0.2.0/24 and friends) for
    the internet, which Python calls "private", so the check is explicit.
    """
    addr = ipaddress.ip_address(ip)
    return not any(addr in net for net in INTERNAL_NETS)


def _cv(times: list[float]) -> float:
    """Coefficient of variation of the gaps between connections.

    Near 0 means clockwork (a timer). Human traffic is bursty and scores high.
    Fewer than 4 connections gives no evidence, so it returns 1.0.
    """
    if len(times) < 4:
        return 1.0
    gaps = [b - a for a, b in zip(times, times[1:])]
    mean = statistics.fmean(gaps)
    if mean <= 0:
        return 1.0
    return statistics.pstdev(gaps) / mean


def window_rows(flows: list[Flow], window: int = WINDOW_SECONDS) -> list[dict]:
    """Group flows by (source host, window) and compute features.

    Beaconing is periodic over minutes, so for every destination the host
    talks to in this window, the timing of its connections is measured over a
    60-minute look-back. ``min_dst_cv`` keeps the most clockwork-like one, and
    ``periodic_dst_prevalence`` says what share of hosts also talk to it. A
    clockwork destination that is outside the office and rare is chosen ahead
    of any other, so a steady harmless service cannot hide a beacon.
    """
    groups: dict[tuple[str, int], list[Flow]] = defaultdict(list)
    by_pair: dict[tuple[str, str], list[float]] = defaultdict(list)
    talkers: dict[str, set[str]] = defaultdict(set)
    for f in sorted(flows, key=lambda f: f.ts):
        groups[(f.src_ip, int(f.ts // window))].append(f)
        by_pair[(f.src_ip, f.dst_ip)].append(f.ts)
        talkers[f.dst_ip].add(f.src_ip)
    n_hosts = max(1, len({f.src_ip for f in flows}))

    def rare(dst):                  # under 10% of hosts, or only one (for small networks)
        return len(talkers[dst]) == 1 or len(talkers[dst]) / n_hosts < 0.1

    rows = []
    for (src, w), fs in sorted(groups.items(), key=lambda kv: (kv[0][1], kv[0][0])):
        dsts = Counter(f.dst_ip for f in fs)
        top_n = dsts.most_common(1)[0][1]
        window_end = (w + 1) * window
        min_cv, periodic_dst = 1.0, None
        suspects = []               # regular, outside and rare: (cv, address)
        for dst in dsts:
            times = by_pair[(src, dst)]
            history = times[bisect.bisect_left(times, window_end - 3600):bisect.bisect_left(times, window_end)]
            cv = _cv(history)
            if cv < min_cv:
                min_cv, periodic_dst = cv, dst
            if cv <= BEACON_CV and _is_external(dst) and rare(dst):
                suspects.append((cv, dst))
        if suspects:
            min_cv, periodic_dst = min(suspects)
        # How many hosts in the network talk to that clockwork destination?
        # An updater is shared by many; a backdoor's controller usually by one.
        prevalence = len(talkers[periodic_dst]) / n_hosts if periodic_dst else 1.0
        dns = [f for f in fs if f.dst_port == 53]
        out_total = sum(f.bytes_out for f in fs)
        in_total = sum(f.bytes_in for f in fs)

        labels = Counter(f.technique for f in fs if f.label == "attack")
        row = {
            "src_ip": src,
            "window_start": w * window,
            "n_flows": len(fs),
            "n_dst": len(dsts),
            "n_ports": len({(f.dst_ip, f.dst_port) for f in fs}),
            "frac_unanswered": sum(f.bytes_in == 0 for f in fs) / len(fs),
            "mean_bytes_out": out_total / len(fs),
            "max_bytes_out": max(f.bytes_out for f in fs),
            "log_total_bytes_out": math.log10(out_total + 1),
            "out_in_ratio": math.log10((out_total + 1) / (in_total + 1)),
            "frac_external": sum(_is_external(f.dst_ip) for f in fs) / len(fs),
            "n_dns": len(dns),
            "mean_query_len": statistics.fmean(len(f.query) for f in dns) if dns else 0.0,
            "max_query_entropy": max((shannon_entropy(f.query.split(".")[0]) for f in dns), default=0.0),
            "top_dst_share": top_n / len(fs),
            "min_dst_cv": min_cv,
            "periodic_dst_prevalence": prevalence,
            "periodic_dst_rare": periodic_dst is not None and rare(periodic_dst),
            "periodic_dst_external": periodic_dst is not None and _is_external(periodic_dst),
            "frac_port_22": sum(f.dst_port == 22 for f in fs) / len(fs),
            # Ground truth, kept apart from the features
            "label": 1 if labels else 0,
            "technique": labels.most_common(1)[0][0] if labels else "",
        }
        rows.append(row)
    return rows


def matrix(rows: list[dict]):
    import numpy as np
    return np.array([[r[k] for k in FEATURES] for r in rows], dtype=float)

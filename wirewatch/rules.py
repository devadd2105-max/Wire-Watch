"""Hand-written detection rules.

Rules are easy to explain and easy to fool. The machine-learning models in
``model.py`` are compared against them, so the README can say honestly where
each one wins.
"""

from __future__ import annotations

RULES = [
    # (technique, test on a feature row, plain-language threshold)
    ("T1046", lambda r: r["n_ports"] >= 50 and r["frac_unanswered"] >= 0.7,
     "50+ host/port pairs in 5 minutes, 70%+ unanswered"),
    ("T1110.001", lambda r: r["frac_port_22"] >= 0.5 and r["n_flows"] >= 20,
     "20+ connections in 5 minutes, mostly to SSH"),
    ("T1071.004", lambda r: r["n_dns"] >= 20 and r["mean_query_len"] >= 40,
     "20+ DNS lookups averaging 40+ characters"),
    ("T1048", lambda r: r["max_bytes_out"] >= 5_000_000 and r["out_in_ratio"] >= 2,
     "a single upload of 5 MB+, sending 100x more than receiving"),
    ("T1071.001", lambda r: r["min_dst_cv"] <= 0.25 and r["periodic_dst_rare"]
     and r["periodic_dst_external"],
     "an outside address contacted on a steady clock (gap variation 25% or less) "
     "that fewer than 10% of hosts (or only one) use"),
]


def apply_rules(row: dict) -> list[str]:
    """Return the techniques whose rule fires for this row."""
    return [tech for tech, test, _ in RULES if test(row)]

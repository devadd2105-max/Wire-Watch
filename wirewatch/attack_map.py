"""MITRE ATT&CK techniques that Wire-Watch can raise, in plain words."""

TECHNIQUES = {
    "T1046": {
        "name": "Network Service Discovery",
        "tactic": "Discovery",
        "why": "One host tried a large number of ports, and most got no answer.",
        "next_step": "Find out what ran the scan on that host, and whether anyone there asked for it.",
    },
    "T1110.001": {
        "name": "Brute Force: Password Guessing",
        "tactic": "Credential Access",
        "why": "Many short, same-sized logins to SSH from one host within minutes.",
        "next_step": "Check the SSH server's log for failed logins, then for a success after them.",
    },
    "T1071.001": {
        "name": "Application Layer Protocol: Web Protocols",
        "tactic": "Command and Control",
        "why": "The host called the same outside address on a steady clock.",
        "next_step": "Look up the address, and compare it with software that is meant to check in, like updaters.",
    },
    "T1071.004": {
        "name": "Application Layer Protocol: DNS",
        "tactic": "Command and Control",
        "why": "Long, random-looking DNS names, many under one domain.",
        "next_step": "List the domain's lookups from that host; normal sites do not need 50-character names.",
    },
    "T1048": {
        "name": "Exfiltration Over Alternative Protocol",
        "tactic": "Exfiltration",
        "why": "Tens of megabytes went out to an address the network rarely talks to.",
        "next_step": "Find which process sent it, and what files it touched just before.",
    },
}


def describe(technique: str) -> str:
    t = TECHNIQUES.get(technique)
    if not t:
        return "Unusual behaviour with no matching technique"
    return f"{technique} {t['name']} ({t['tactic']})"

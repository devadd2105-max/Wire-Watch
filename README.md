<!-- terminal-header:start -->
<p align="center"><img src="assets/banner.svg" alt="Wire-Watch: AI-assisted network intrusion detection that explains itself" width="100%"></p>

<p align="center"><a href="https://devadd2105-max.github.io/Wire-Watch/"><b>Project page</b></a> · <a href="https://devadd2105-max.github.io/Wire-Watch/#run">Run it</a> · <a href="https://devadd2105-max.github.io/">Portfolio</a> · Built by Balamurugan <b>Devadarshan</b></p>
<!-- terminal-header:end -->

# Wire-Watch

An AI-assisted network intrusion detector that explains itself. It reads connection logs, groups each computer's behaviour into 5-minute windows, and flags attacks three ways: hand-written rules, an anomaly detector that only knows what "normal" looks like, and a classifier trained on labelled attacks. Every alert names a MITRE ATT&CK technique, says why it fired and suggests what an analyst should check next.

Built by **Balamurugan Devadarshan**.

## Why three detectors

Each one fails differently, and the point of the project is to measure how.

| Detector | Good at | Weak at |
|---|---|---|
| Rules | Clear, explainable, no false alarms on the traffic they were written for | Miss anything just outside their thresholds |
| Anomaly detector (Isolation Forest) | Needs no attack examples, so it can catch new attacks | Flags anything merely unusual, so many false alarms |
| Classifier (Random Forest) | Sharp and names the technique for attacks it has seen | Can be blind to attacks it was never shown |

`detect` raises an alert only when at least two of them agree (change it with `--min-votes`).

## What it detects

| ATT&CK technique | What it looks like in the logs |
|---|---|
| T1046 Network Service Discovery | One host touching hundreds of ports, most unanswered |
| T1110.001 Password Guessing | Bursts of short, same-sized SSH logins |
| T1071.001 Web Protocols (C2 beaconing) | A host calling a rare outside address on a steady clock |
| T1071.004 DNS (tunnelling) | Many long, random-looking DNS names within a few minutes |
| T1048 Exfiltration Over Alternative Protocol | A large upload (5 MB or more) that sends far more than it receives |

## Results

Trained on three simulated office days and tested on two different days (5,759 host windows, 107 with attacks). Full table in [reports/evaluation.md](reports/evaluation.md).

| Method | Precision | Recall | F1 | False alarms |
|---|---|---|---|---|
| Rules | 1.00 | 0.92 | 0.96 | 0 |
| Anomaly detector | 0.40 | 0.36 | 0.37 | 58 |
| Classifier | 1.00 | 0.95 | 0.98 | 0 |

**The interesting result:** when DNS tunnelling is left out of the classifier's training, its recall on DNS tunnelling falls to 0.08, while the anomaly detector still catches 0.92. That is the case for keeping an unsupervised detector beside a trained one.

**A lesson from building it:** a simple "steady clock" beacon rule fired over a thousand false alarms, because a normal software updater also checks in every 10 minutes. Adding one feature, how many hosts share that destination, brought the false alarms to zero: an updater is used by many machines, a backdoor's controller by one.

## Honest limits

- **The data is simulated.** The simulator is in `wirewatch/simulate.py`, and I wrote the rules knowing how it makes attacks, so these scores are optimistic. Real traffic is messier.
- **Beacons need history.** A beacon is only visible after a few check-ins, so its first windows are missed.
- **Window-level, not packet-level.** It sees connection summaries, not payloads.

**Next step:** run the same pipeline on a public research dataset such as UNSW-NB15 or CIC-IDS2017, or on Zeek connection logs from a home lab, and compare.

## Run it

Needs Python 3.10+.

```bash
pip install -r requirements.txt
python -m wirewatch simulate --day 20 --out day20.csv     # make a day of traffic
python -m wirewatch detect day20.csv                      # print alerts (times are UTC)
python -m wirewatch evaluate --report reports/evaluation.md
python -m unittest discover -s tests
```

`simulate` takes `--attacks T1046,T1048` to choose which attacks appear.

## How it works

```
flows (CSV) -> features.py: one row per host per 5 minutes (16 features)
            -> rules.py       ┐
            -> model.py       ├-> alerts with ATT&CK technique, reason and next step
               (anomaly +     ┘
                classifier)
```

Key features: distinct host/port pairs, share of unanswered connections, bytes sent, DNS name length and randomness (Shannon entropy), how clockwork-like the timing to each destination is (coefficient of variation of the gaps), and how many hosts share that destination.

## Safety

Wire-Watch only reads logs. It sends no traffic and contains no attack code: the "attacks" are rows in a CSV made by the simulator. Model files are saved with pickle, so only load ones you made yourself.

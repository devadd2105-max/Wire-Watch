# Wire-Watch evaluation

Trained on simulated days [1, 2, 3], tested on days [11, 12].
Test set: 5759 host windows of 5 minutes, 107 of them containing an attack.

## Overall

| Method | Precision | Recall | F1 | False alarms |
|---|---|---|---|---|
| Rules | 1.00 | 0.92 | 0.96 | 0 |
| Anomaly detector | 0.40 | 0.36 | 0.37 | 58 |
| Classifier | 1.00 | 0.95 | 0.98 | 0 |

## Recall by ATT&CK technique

| Technique | Rules | Anomaly detector | Classifier |
|---|---|---|---|
| T1046 Network Service Discovery | 1.00 | 0.60 | 1.00 |
| T1048 Exfiltration Over Alternative Protocol | 0.67 | 1.00 | 1.00 |
| T1071.001 Application Layer Protocol: Web Protocols | 0.93 | 0.03 | 0.93 |
| T1071.004 Application Layer Protocol: DNS | 0.92 | 0.92 | 1.00 |
| T1110.001 Brute Force: Password Guessing | 1.00 | 1.00 | 1.00 |

The classifier named the right technique for 100% of the attacks it caught.

Features the classifier leaned on most: periodic_dst_prevalence (0.103), frac_port_22 (0.096), frac_unanswered (0.09), mean_bytes_out (0.08), max_query_entropy (0.079).

## An attack the classifier never saw

With T1071.004 (Application Layer Protocol: DNS) left out of training:

- Classifier recall on it: 0.08
- Anomaly detector recall on it: 0.92
- Rules recall on it: 0.92

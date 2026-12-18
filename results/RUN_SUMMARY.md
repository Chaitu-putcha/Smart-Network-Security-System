# Measured implementation run

**Data:** CIC-IDS2017 Friday DDoS public mirror (same-day, binary subset). Source file SHA-256 is recorded in metrics.json. The source file contained 97,718 BENIGN and 128,027 DDoS labels; a capped sample of 10,000 records was reduced to 9,818 clean unique records. No original IPs or payloads are retained in the subset.

| Split | Records |
|---|---:|
| Train | 5,890 |
| Validation | 1,964 |
| Held-out test | 1,964 |

20 fitted models (four configurations × five seeds). Fixed split; selection by validation macro F1. Selected: **RF unweighted**, seed 4806.

| Selected model held-out metric | Measured value |
|---|---:|
| Accuracy | 100.00% |
| Macro F1 | 1.0000 |
| Attack recall | 100.00% |
| Benign false-positive rate | 0.00% |

**Caution:** This is a narrow same-day binary subset. The selected model's perfect score does **not** establish performance on new days, other classes, other networks or live traffic; residual correlations can inflate results. Do not claim superiority over the base paper.

## Replayed flow measurements (HTTP smoke, unpaced)
| Metric | Observed |
|---|---:|
| Offered / processed | 300 / 300 |
| Benign / threat predictions | 144 / 156 |
| Rejected / unfinished | 0 / 0 |
| Wall duration | 7.814 s |
| Throughput | 38.39 flows/s |
| Median alert generation latency | 24.3361 ms |
| p95 alert generation latency | 28.3044 ms |
| Peak process RSS | 141.81 MiB |
| Audit chain entries verified | 156 / 156 |
| Automated unit/integration tests | 27 passed |
| HTTP test | Passed |
| Browser rendering / interaction | Not verified (Chromium executable unavailable) |

Replay metrics are from this single local run only; speed differs by hardware and workload. Latency begins at flow processing, not at packet arrival, and excludes audit write. Throughput includes synchronous audit overhead. No repeated runtime trial or full guide acceptance has been completed.

Environment: Python 3.12.16, scikit-learn 1.8.0, Linux-6.18.64-x86_64-with-glibc2.41.

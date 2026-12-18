# Smart Network Security System for Real-Time Intrusion Detection and Threat Analysis
**Raghu Engineering College (Autonomous), CSE-A, Batch-6 (23AB6)**  
Guide: Mr. K. Pavan Kumar  
23981A0519 — GEDALA GAYATHRI  
23981A0550 — PUTCHA CHAITANYA  
23981A0525 — KAMANA BALA RAMA KRISHNA  
23981A0559 — THULAGAPU VENKATA SUJITH SARMA

## Threat analysis and validation

Run safe demo evaluates synthetic connection starts and failed sign-ins in memory. Live indicators returns to current session evidence. Demo actions send no traffic to outside hosts. Enable Alert sound to hear a test tone and subsequent review notifications while the page is open. Hide IPs applies to the review queue and its filtered JSON export only. The packet and labelling screens contain addresses.

The rule engine tracks up to 4,096 new inbound TCP SYN flows over a rolling ten seconds. It flags 12 distinct local ports per peer (Medium), 60 starts from a peer to one port (High), or 120 starts across at least ten peers to one port (Critical). An isolated experimental model flag has Low review priority. Interface warnings use Medium. Priorities are heuristic. Retries, NAT, legitimate peaks and spoofing can mislead. Slow patterns, UDP attacks and traffic outside the selected local IPv4 interface can be missed. Matching rule keys have a 30-second cooldown. Up to 200 packet indicators remain in RAM until the next capture. The separate replay audit does not store them.

Login checks use an authorized CSV only. See data/example_logins.csv for synthetic records. Five failed sign-ins for the same IPv4 address within 60 seconds prompt review. No passwords or usernames are needed. These rules are separate from binary ML.

Model evaluation recomputes DDoS precision, recall, F1, accuracy and false positive rate from saved predictions. For a field study, use independent timestamped lab ground truth, stop capture, load the retained flows and label only matched cases. Record coverage, sample size and class balance. Evaluate unknown cases separately. The supplied examples do not validate live accuracy.

## One Windows launcher
Extract the entire folder and run START_WINDOWS.bat. Use 64-bit Python 3.13 or 3.12 and internet for first setup. The launcher sets up dependencies and attempts Scapy automatically. The local service runs at http://127.0.0.1:8502 and uses a separate %LOCALAPPDATA%/SentinelFlow/review audit path. Ctrl+C stops it. Use one instance. The sidebar opens all modules within the same local dashboard. See START_HERE.txt for the demo.

## Optional local IPv4 flow analysis
Install the Npcap driver from https://npcap.com/#download (official vendor); use only the ordinary local interface, not Wi-Fi monitor mode. Scapy documentation recommends Npcap for Windows: https://scapy.readthedocs.io/en/latest/installation.html#windows. If capture is denied, check Npcap installation and permissions; do not bypass restrictions.

Restart START_WINDOWS.bat and select **Packet & flow analysis**. Select your own Wi-Fi/Ethernet adapter; confirm authorization and start capture. Visit an ordinary web page. The local IPv4 TCP/UDP flow table shows first observed source/destination IP and port, transport protocol, counts, aggregate payload length, and termination reason. No packet payload is retained, no packets are sent by the capture module, no PCAP is written. Other devices' transit traffic is ignored. The local interface is monitored in ordinary mode, and only packets involving one of its own IPv4 addresses are retained. Capture may be incomplete due to interface, OS, driver, capture permissions, fragmentation, IPv6, and kernel drops (not measured).

Experimental binary ML is opt-in: if checked, RF scores only bidirectional TCP flows whose first observed packet was SYN without ACK and end reason is TCP close (RST or FIN in both directions). Idle/time-window/manual-stop flows are not scored. The 12 numerical features approximate CICFlowMeter payload length and microsecond IAT semantics. Historical first-packet double-counting in average packet size is approximated because it appears in the supplied dataset, as also discussed in https://github.com/ahlashkari/CICFlowMeter/pull/170. Flow boundaries, timing, segmentation, capture loss and extractor version can differ. No feature-level parity with CIC-IDS2017 raw captures, field accuracy, or calibrated confidence has been established. A DDoS output is an experimental model review flag, not an attack diagnosis. The model remains binary; no Port Scan/Brute Force classification, severity calibration or blocking is implemented.

The module caps active flows and pending results at 2,000 each, retains the most recent 200 completed records, and stores session data in memory only. Idle threshold 15 seconds, maximum window 60 seconds. Export session JSON on demand; it includes private IP endpoint metadata, so redact before sharing. Replay audit and live flow session are separate. No public deployment or remote access is supported.

Validation: 41 automated workspace tests passed, including deterministic flow metadata, scoring and eligibility checks. Synthetic metadata score tests are not accuracy tests. HTTP endpoints and opt-in guard tested; Scapy/Npcap, real capture, and updated V3 browser interface have **not** been tested in the workspace or on Windows. See results/v3_test_report.txt and results/v3_api_test.json. Earlier V2 Windows screenshots validate V2 network telemetry only.

## Live dashboard
In addition to the preserved ML dataset replay, the sidebar now has **Live dashboard**. Select Wi-Fi/Ethernet from the interface dropdown, then Start monitoring. Browse a normal website or stream a video in another tab; rate counters and the history chart should change according to ordinary network activity. Stop ends collection. On Windows, the updated launcher uses its own review storage path. Do not overwrite the previous working project.

- Uses psutil OS network interface counters, sampled about once per second. No Npcap, packet sniffing, or administrator access is intentionally required. Interface availability and permissions are OS-dependent.
- Download/upload rates are counter differences multiplied by 8 and divided by elapsed time and 1,000,000; packet rates are packet differences divided by elapsed time.
- The warning rule is configurable: three consecutive observations meeting or exceeding a per-direction packet/s threshold create one warning until the rate drops below the threshold. It can flag legitimate traffic and miss attacks. Default 5,000 pps is an illustrative configuration, not a validated attack threshold.
- Live interface warnings are session-only and held in memory, not the ML replay's checkpointed audit database. History is capped at 120 samples and warnings at 100.
- Documentation: https://psutil.readthedocs.io/stable/#network
- Evidence: results/v2_test_report.txt and results/v2_http_test.json. Workspace test sampled real loopback interface and successfully processed the original 300 replay rows; 156 audit records verified; 34 software tests passed. Actual student Windows Wi-Fi behavior and true live attack detection still require validation.

## What is implemented
- Twelve numeric CIC flow features, finite/nonnegative schema validation, explicit rejection counts.
- Random Forest and Decision Tree, unweighted and class-weighted, five seeds with a fixed stratified 60/20/20 split (rounded); select on validation macro F1.
- Bundled model and 300 held-out flow records (labels stripped).
- Browser dashboard for replay, accepted/rejected counts, predictions, latency, throughput, RAM, recent alerts, model comparison and confusion matrix; upload compatible authorized CSV up to 7.5 MB / 10,000 records.
- SQLite alert history, immutable-record hash chain with separate local checkpoint, verification and JSON export.
- Explanation **heuristic**: global tree importance × distance from training median (IQR-normalized). Not SHAP, model-local attribution, or causal explanation.
- Model training CSVs, measured results JSON, 9 graphs, automated tests and HTTP replay evidence.

## Actual data and reproducibility
The shipped model is trained on the CIC-IDS2017 Friday DDoS CSV from a public GitHub mirror:
https://github.com/nguyentlam/cic_ids_2017_gaussian_binary/blob/main/Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv

Downloaded file SHA-256: `6ff1580f5f81c0ae28a26f7631721018577f5f7c5e0feac28b795fcfe7b411ee` (77,123,859 bytes); matches the independently published mirror metadata at:
https://huggingface.co/datasets/c01dsnap/CIC-IDS2017/blob/main/Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv

Official source: https://www.unb.ca/cic/datasets/ids-2017.html.
Cite I. Sharafaldin, A. Habibi Lashkari, and A. A. Ghorbani, “Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization,” ICISSP 2018, pp. 108–116, https://doi.org/10.5220/0006639801080116.

The raw 77 MB file is not bundled. The cleaned, capped twelve-feature subset (no IP addresses or payload) is included as `data/training_subset.csv`. Sampling is per class (maximum 5,000 per class per input file); invalid values removed; exact duplicate features deduplicated and conflicting labels excluded. It is **not** a prevalence-representative, full CIC-IDS2017 or cross-day evaluation.

To repeat the original training, download the referenced CSV and save it in `data/raw/github-DDos.csv`. Verify its SHA-256 before running:
```powershell
Get-FileHash data/raw/github-DDos.csv -Algorithm SHA256
.\.venv\Scripts\python.exe train.py --csv data/raw/github-DDos.csv --runs 5 --cap 5000 --source-note "CIC-IDS2017 Friday DDoS public mirror; same-day binary subset"
.\.venv\Scripts\python.exe graphs.py
```
To train using other authorized labeled CIC-compatible files, pass their paths after `--csv`. Restart server after retraining. Save prior results and model first. For an explicitly artificial smoke test, use `train.py --demo` (overwrites model and results; synthetic labels and performance are NOT real results). The supplied synthetic baseline metrics are kept separately.

## Verification and scope
Run python -m unittest discover -s tests -v and python check_demo.py from the project virtual environment. The second check uses temporary audit storage. See results/unified_tests.txt and results/unified_demo.txt. Prior experiment logs are historical. Browser, Windows driver and live classifier accuracy require separate validation. The RF model distinguishes BENIGN and DDoS. No automatic blocking or multiclass classifier is included. Use trusted model files only. Keep the server on loopback.

## Project layout
- `app.py` local backend + replay controller
- `core.py` validation, predictor, audit
- `train.py` reproducible training / evaluation
- `web/index.html` responsive dashboard
- `graphs.py` actual training charts
- `models/` locally trained model
- `data/` cleaned subset and replay
- `tests/` automated checks
- `results/` measured evaluation and smoke evidence

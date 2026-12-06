# Threat-Enriched IDS: Project Workflow

## Our project goal

We are building a service that reads Suricata EVE JSON alerts and enriches public IP addresses with reputation data. We filter invalid and non-public IPs, avoid unnecessary repeated lookups, and use a SQLite cache. When a result is not cached, we query AbuseIPDB and VirusTotal. We combine alert severity and available reputation results into a threat score, priority, and readable reason. We provide assessments for review and do not automatically block traffic.

## What we have built

We have implemented alert parsing, public-IP filtering, lookup deduplication, SQLite caching, asynchronous AbuseIPDB and VirusTotal clients, threat scoring, assessment logging, and runtime metrics. The active pipeline uses `src/scoring_pipeline.py`.

We have added internal-only alert assessments, complete-line reading, basic rotation handling, provider request pacing and quota cooldowns, and a bounded ingestion queue. The pipeline passed 24 offline tests on Linux/Python 3.12. On Windows, 23 tests passed and one Linux-specific test was skipped. We also replayed all 487 captured alerts with the updated pipeline on Windows. The first run made 16 successful API requests for eight public IPs, and the cached repeat made no API requests. Continuous processing on the Suricata VM and scoring evaluation with labeled scenarios remain pending.

## Phase plan and completion checks

### Phase 1: Alert parser

**Work:** We read EVE log lines individually, parse each line as JSON, and keep events whose `event_type` is `alert`. We extract the timestamp, source and destination IPs, alert signature, and severity for later processing.

**Completion check:** Our sample EVE file produces two alert records, while its DNS event is ignored. We can process the sample from the beginning of the file.

**Status: Done.**

### Phase 2: IP filtering and deduplication

**Work:** We validate both source and destination IPs. We exclude invalid, non-public, and multicast addresses from external reputation lookups. We track recent lookups so repeated alerts do not trigger unnecessary requests. We still display every alert, including repeated ones.

**Completion check:** We accept public unicast addresses, reject private, invalid, and multicast addresses, and identify repeated lookup attempts without dropping their alerts.

**Status: Prototype done.**

### Phase 3: SQLite cache

**Work:** We store provider results using the IP and provider as the record key, with an expiration time (TTL). We check the cache before making a provider request. A valid result is a cache hit; a missing or expired result is a cache miss. Cache data remains available across program restarts.

**Completion check:** We can read a stored result after reopening the cache, and the result becomes a miss after its TTL expires. Our main workflow distinguishes cache hits from misses.

**Status: Prototype done.**

### Phase 4: Asynchronous API clients

**Work:** We query AbuseIPDB and VirusTotal for uncached public IPs. Requests to different providers can run concurrently. Each provider is paced separately: at least 1 second between AbuseIPDB request starts and 16 seconds between VirusTotal request starts. A successful result is cached. Ordinary failed lookups can retry on a later alert, subject to pacing. HTTP 429 starts a provider-wide cooldown, honoring a longer `Retry-After` value when available. Other uncached lookups for that provider are deferred during the cooldown.

**Completion check:** Offline tests verify both response formats, successful-provider cache reuse, ordinary failure retry, request spacing, and 429 cooldown. Prior live requests to both APIs succeeded with the sample and captured alerts.

**Status: Implemented and verified offline. Updated quota handling still needs a VM integration check.**

### Phase 5: Threat scoring

**Work:** Our main pipeline calls `score_threat()` from `src/scoring_pipeline.py`. We combine alert severity, AbuseIPDB confidence, and VirusTotal malicious and suspicious counts. Each assessment includes a score from 0 to 100, a Low, Medium, or High priority, a reason, and a reputation-data status. This is our project's priority indicator, not a calibrated probability of malicious activity.

If an alert has no public IP, we retain a severity-only assessment with `assessment_scope: "alert"`, `ip: null`, and `reputation_status: "unavailable"`. We do not send private IPs to the providers. The scoring weights and thresholds are unchanged. Alert frequency does not contribute to the active score.

**Scoring rule:** Suricata severity 1, 2, or 3 adds 40, 20, or 0 points. AbuseIPDB adds half its confidence score, rounded down. VirusTotal adds up to 30 points for malicious detections (10 each) and up to 10 for suspicious detections (5 each). The total is capped at 100. Scores below 30 are Low, 30–69 are Medium, and 70 or above are High. Missing provider data adds no points and is marked partial or unavailable.

**Completion check:** Regression tests preserve the observed scoring examples. The pipeline logs internal-only alerts and explicitly represents missing provider data. Tests verify calculation behavior, not detection accuracy.

**Status: Prototype done. Scoring accuracy has not yet been evaluated with labeled traffic.**

### Phase 6: Logging and metrics

**Work:** We append assessments to a JSONL file. We count processed alerts, filtered IP fields, duplicate lookups, cache hits and misses, API successes and failures, lookups skipped during provider cooldown, and maximum queue depth. We measure average processing time and average queue wait separately.

**Completion check:** Offline tests verify assessment records, metrics for failures and cooldown, and reader progress during an API wait. The updated pipeline processed all 487 captured alerts on Windows. The initially uncached run made 16 successful API requests with no API failures. The cached repeat recorded 974 cache hits, no cache misses, and no API requests. Processing time and queue wait are listed in the Windows replay results below.

**Status: Implemented and verified with offline tests and captured-log replay on Windows. Continuous VM validation remains pending.**

### Phase 7: Firewall blocking

**Status: Outside our project scope. We produce assessments for review and do not automatically block traffic.**

### Phase 8: Real Suricata integration

### Phase 8: Real Suricata integration

**Work:** We have processed all 487 alerts from a captured Suricata EVE log using the updated pipeline on Windows. Next, we will run the updated Python service on the Suricata VM and verify that newly written alerts are read, enriched, scored, and logged automatically.

**Completion check:** New traffic produces an alert and the running service processes it automatically. We will also check queue behavior, API cooldown, and log rotation on the VM.

**Status: Updated captured-log replay passed on Windows. Continuous VM integration remains pending.**

## Our next steps and evaluation

We have completed the updated offline tests and full captured-log replay on Windows. Next, we will test continuous processing on the Suricata VM and document the operations that produced the test alerts.

## Project structure

- `src/main.py` — command-line entry point and monitoring workflow
- `src/parser.py` — complete-line reading, basic rotation handling, and alert extraction
- `src/ip_filter.py` — validation and selection of public IPs
- `src/dedup.py` — recent lookup tracking
- `src/cache.py` — SQLite TTL cache for provider results
- `src/api_clients.py` — provider requests, response validation, and HTTP error details
- `src/rate_limit.py` — per-provider request spacing and 429 cooldown
- `src/scoring_pipeline.py` — threat score, priority, and reason
- `src/event_log.py` — JSONL assessment records
- `src/metrics.py` — alert, cache, API, deduplication, and timing counters
- `requirements.txt` — Python dependencies
- `tests/sample_eve.json` — sample EVE data for local validation
- `tests/dedup_demo.json` — repeated alerts for the deduplication demo
- `tests/test_api_clients.py` — offline tests for both API clients
- `tests/test_pipeline.py` — cache, retry, internal-only alert, queue, dry-run, and finite-replay tests
- `tests/test_parser.py` — partial writes, UTF-8, rotation, truncation, and EOF tests
- `tests/test_rate_limit.py` — request spacing, cooldown, and HTTP 429 tests
- `tests/test_scoring_pipeline.py` — regression tests for the active scoring rules
- `docs/results/replay_summary.md` — earlier and updated replay results and their limits
- `logs/eve.json` — captured Suricata EVE input for replay testing

## Input and current output

We use `tests/sample_eve.json` for small checks and `logs/eve.json` for captured-log replay. The captured file contains 487 alerts and eight unique public IPs. We skip non-alert events. Reputation information was queried during testing, after traffic capture; it does not reconstruct historical provider ratings.

Our output shows each alert, provider and cache results, the threat assessment, and cumulative runtime metrics. For example, a sample alert with cached reputation data produced:

```text
ALERT src=1.2.3.4 sig=ET SCAN Potential SSH Scan
  CACHE HIT: 1.2.3.4 / abuseipdb
  CACHE HIT: 1.2.3.4 / virustotal
  THREAT: 1.2.3.4 / High (score=88, reputation=complete)
  REASON: Suricata severity 2; AbuseIPDB confidence 76/100; VirusTotal 4 malicious, 0 suspicious
```

Provider results and scores can change. Assessment records are saved in `logs/assessments.jsonl`, and the `METRICS` line shows counts and average processing time for the current run.

## Running our project

We use Python 3.11 or newer. Commands run from the repository root with the virtual environment activated:

```powershell
python -m pip install -r requirements.txt
```

We create a local `.env` file with our own keys:

```text
ABUSEIPDB_API_KEY=your-own-key
VIRUSTOTAL_API_KEY=your-own-key
```

Git ignores `.env`. We keep actual keys outside source code and documentation.

### Offline checks

```powershell
python -m unittest discover -s tests -p "test_*.py" -v
```

The update passed 24 tests on Linux/Python 3.12. The open-file rename test is skipped on Windows because open-file rename behavior differs; it is exercised on Linux. Tests use temporary files and mocked provider responses, without real API requests or writes to our normal assessment log.

### Preview lookup decisions

```powershell
python -m src.main --log tests/dedup_demo.json --dry-run --once
```

Dry-run mode checks the cache and deduplication decisions, but sends no API requests and writes no threat assessments.

### Replay a recording and exit automatically

```powershell
python -m src.main --log tests/sample_eve.json --once --assessment-log logs/sample_after_update.jsonl
```

For the full captured recording:

```powershell
python -u -m src.main --log logs/eve.json --once --assessment-log logs/replay_after_update.jsonl | Tee-Object -FilePath logs/replay_after_update_output.txt
```

`--once` reads existing content from the beginning, drains queued alerts, and exits at EOF. It is for a finished recording. It accepts a final complete JSON record without a newline. Use a new assessment-log filename for each run: assessment records are appended, not overwritten.

Uncached provider results are queried and cached. Cached results normally expire after 3,600 seconds. VirusTotal request starts are spaced at least 16 seconds apart, so a replay with uncached IPs can take noticeably longer than a cached replay. A 429 response can leave assessments partial or unavailable. The program does not wait for quota recovery at the end of a finished recording or revise earlier assessments automatically; a later replay can retry after recovery.

### Follow a live log on the VM

We run the Python engine on the same Ubuntu VM as Suricata. This test checks whether newly generated alerts are automatically read, enriched, scored, and logged.

The commands below run on the Linux VM. Replace the project directory and Suricata log path if our VM uses different locations.

#### 1. Update the project

Open a terminal and enter the existing repository:

```bash
cd ~/Threat-enriched-ids
git status -sb
```

Save or commit any local changes before updating:

```bash
git switch main
git pull --ff-only origin main
git log -1 --oneline
```

#### 2. Prepare the Python environment

We need Python 3.11 or newer:

```bash
python3 --version
```

If the VM does not already have a virtual environment, create one:

```bash
python3 -m venv .venv
```

Activate it and install the dependencies:

```bash
source .venv/bin/activate
python -m pip install -r requirements.txt
```

#### 3. Configure API keys on the VM

Open the local configuration file from the repository root:

```bash
nano .env
```

Add our own API keys:

```text
ABUSEIPDB_API_KEY=your-own-abuseipdb-key
VIRUSTOTAL_API_KEY=your-own-virustotal-key
```

Save with Ctrl+O, press Enter, and exit with Ctrl+X.

Check that both keys can be loaded without displaying their values:

```bash
python -c "import os; from dotenv import load_dotenv; load_dotenv('.env'); print('AbuseIPDB:', bool(os.getenv('ABUSEIPDB_API_KEY'))); print('VirusTotal:', bool(os.getenv('VIRUSTOTAL_API_KEY')))"
```

Both should print `True`. This confirms that the keys are loaded; successful API requests confirm that they work.

We keep `.env` local. Git ignores this file.

#### 4. Run the offline tests

```bash
python -m unittest discover -s tests -p "test_*.py" -v
```

The tests should finish with `OK`. They use mocked API responses and do not make real provider requests.

#### 5. Check Suricata and the live log

For a VM where Suricata runs as a system service:

```bash
sudo systemctl status suricata --no-pager
```

The expected status is `active (running)`. If the configured service is stopped, start it:

```bash
sudo systemctl start suricata
```

If Suricata is already running manually, keep that instance running.

Confirm that the live EVE log exists:

```bash
sudo ls -l /var/log/suricata/eve.json
```

We use the file that Suricata is currently writing. The repository's captured `logs/eve.json` is used for recording replay.

The user running Python must have permission to read the live log.

#### 6. Terminal A: Start the Python engine

From the repository root, with `.venv` activated:

```bash
mkdir -p logs
```

Start continuous processing and save the console output:

```bash
python -u -m src.main --log /var/log/suricata/eve.json --assessment-log logs/vm_live_assessments.jsonl 2>&1 | tee logs/vm_live_output.txt
```

Keep this terminal running. The engine may initially show no output while waiting for new alerts.

We omit `--once` and `--from-start`, so the engine follows new records written after startup. In follow mode, it waits for a complete line ending in a newline.

Use new output filenames for later test runs. Assessment records are appended to their file.

#### 7. Terminal B: Watch new Suricata alerts

Open a second terminal:

```bash
sudo tail -n 0 -F /var/log/suricata/eve.json | jq --unbuffered -c 'select(.event_type=="alert")'
```

If `jq` is not installed:

```bash
sudo apt install jq
```

Then run the monitoring command again.

#### 8. Terminal C: Generate test traffic

Open a third terminal and run the test request from Suricata's official quickstart:

```bash
curl http://testmynids.org/uid/index.html
```

This test requires rule `2100498` to be loaded and the request traffic to pass through the interface monitored by Suricata.

The expected alert signature is:

```text
GPL ATTACK_RESPONSE id check returned root
```

Check both monitoring terminals:

- Terminal B should show a new Suricata alert.
- Terminal A should show the corresponding alert, provider or cache results, threat priority, reason, and metrics.

For an uncached public IP, successful queries produce `LOOKUP OK`. Valid cached results produce `CACHE HIT`. VirusTotal request starts are spaced at least 16 seconds apart, so processing consecutive uncached IPs can take time.

The test does not require a High priority. The score depends on the alert severity and available provider results.

#### 9. Check the saved assessment

In Terminal C, return to the repository root:

```bash
cd ~/Threat-enriched-ids
tail -n 3 logs/vm_live_assessments.jsonl
```

Find the assessment matching the new alert's timestamp, signature, and IP addresses.

Check that it contains:

- `score`
- `priority`
- `reason`
- `reputation_status`

When usable results from both providers are available, `reputation_status` should be `complete`. One available provider produces `partial`; neither produces `unavailable`.

The live integration check passes when a newly generated Suricata alert is automatically processed and its corresponding assessment is saved.

We save the traffic-generation command, test time, console output, and assessment record as evidence. Once the expected assessments have been written, stop the Python engine with Ctrl+C.

#### Troubleshooting

| Observation | What to check |
|---|---|
| No new alert in Terminal B | Test request response, loaded rules, monitored interface, and EVE output path |
| Alert appears in B but not A | Python process, input path, and file-reading permissions |
| `missing ... API key` | The VM's `.env` and loaded environment variables |
| HTTP 401 or 403 | Provider error details, API key, account activation, or permissions |
| HTTP 404 | Request path and whether the requested report is available |
| HTTP 429 or `DEFERRED` | Provider quota and cooldown; retry after recovery |
| `reputation=partial` | Which provider result is missing or failed |

If Python reports `Permission denied`, an administrator can grant the current user access to the current log:

```bash
sudo setfacl -m "u:$(id -un):rx" /var/log/suricata
sudo setfacl -m "u:$(id -un):r" /var/log/suricata/eve.json
```

If `setfacl` is unavailable, install the `acl` package. These permissions apply to the current file; access after log rotation needs separate validation.

This procedure verifies the live processing workflow. We evaluate scoring quality separately using documented normal and controlled test scenarios.

Reference: [Suricata Quickstart Guide](https://docs.suricata.io/en/latest/quickstart.html).
### Queue and output behavior

The default queue holds up to 1,000 parsed alerts. `--queue-size 100`, for example, uses a smaller queue. One consumer processes alerts and can query different providers concurrently. The producer can read ahead during API waits, but pauses when the queue is full. The queue absorbs bursts; it does not increase provider quotas.

For an alert with public IPs, we write one assessment per distinct public IP. For an alert without a public IP, we write one alert-level assessment with no external lookup. Consequently, an alert with two public IPs can produce two assessment records. `filtered_ips` counts fields rejected for lookup, not unique addresses or dropped alerts.

Processing time starts when the consumer takes an alert and includes pacing, lookup, cache, output, and assessment logging work. Queue wait starts after parsing and is reported separately. Neither measures the full time from packet capture to assessment.

Rate pacing and cooldown exist only in this process and reset on restart. Other applications using the same key share its account quota. A 429 starts at least a 60-second cooldown; longer server `Retry-After` values take precedence. Repeated 429s increase the fallback delay up to one hour. Deferred lookups are not counted as API failures because no HTTP request was made.

## Local validation results

### Parser and startup

Command:

```powershell
python -m src.main --log tests/sample_eve.json --from-start --dry-run
```

Result: our program starts without relative-import errors. It processes two alert events and skips the DNS event. Dry-run mode does not send API requests.

### Public IP filtering

Command:

```powershell
python -c "from src.ip_filter import get_public_ip; print(get_public_ip('1.2.3.4')); print(get_public_ip('10.0.0.5')); print(get_public_ip('invalid'))"
```

Observed output:

```text
1.2.3.4
None
None
```

Result: we accept the public IP and reject the private and invalid values.

### SQLite cache hit and expiry

Command:

```powershell
python -c "import time; from src.cache import ReputationCache; c=ReputationCache(); c.put('1.2.3.4', 'expiry_demo', {'score': 42}, ttl_seconds=1); print('immediate:', c.get('1.2.3.4', 'expiry_demo')); time.sleep(1.2); print('after expiry:', c.get('1.2.3.4', 'expiry_demo')); c.close()"
```

Observed output:

```text
immediate: {'score': 42}
after expiry: None
```

Result: we can retrieve the cached value before expiry; after expiry, we get a cache miss.

### Combined Phase 2 and Phase 3 validation

Command:

```powershell
python -c "from src.ip_filter import get_public_ip; from src.cache import ReputationCache; import time; print(get_public_ip('1.2.3.4')); print(get_public_ip('10.0.0.5')); print(get_public_ip('invalid')); c=ReputationCache('data/phase23_check.sqlite3'); c.put('1.2.3.4','abuseipdb',{'score':42},ttl_seconds=1); print(c.get('1.2.3.4','abuseipdb')); time.sleep(1.2); print(c.get('1.2.3.4','abuseipdb')); c.close()"
```

Observed output:

```text
1.2.3.4
None
None
{'score': 42}
None
```

Result: public IP filtering and cache storage and expiry work together as expected.

### Deduplication demo

Command:

```powershell
python -m src.main --log tests/dedup_demo.json --from-start --dry-run
```

Result: for an uncached IP/provider pair, the first alert shows `NEW lookup needed` and the repeated alert shows `DUPLICATE lookup`. If we already have a cached result, our program shows `CACHE HIT` instead. We still see both alerts.

### Phase 4: API clients and pipeline

Command:

```powershell
python -m unittest discover -s tests -p "test_*.py" -v
```

Earlier result: the original three offline tests passed. They covered both provider response formats and retry without repeating a successful lookup. The updated test suite also covers the fixes described above.

We also ran `tests/sample_eve.json` with our locally configured API keys. AbuseIPDB and VirusTotal returned usable results for `1.2.3.4` and `8.8.8.8`. Later runs showed cache hits. Provider reputation values can change, so we do not treat the observed values as fixed expected results.

### Earlier full captured-log replay

Before the queue and reader update, we queried both APIs for the eight public IPs in small batches, then replayed all 487 alerts using those cached results.

| Metric | Observed result |
|---|---:|
| Alerts processed and assessment records saved | 487 |
| High / Medium / Low priorities | 4 / 132 / 351 |
| Assessments with complete reputation data | 487 |
| Cache hits / misses | 974 / 0 |
| Cache hit rate | 100% |
| API requests during the full cached replay | 0 |
| Average processing time per alert | 1.06 ms |

The four High assessments shared the BlackSun rule, severity 1, IP `103.224.182.211`, and score 70. These are four assessment records, not four confirmed attacks or distinct attack types. The rule was triggered in the captured traffic; its intended test scenario still needs confirmation.

The 1.06 ms value is one earlier cached replay observation. It is not a benchmark of this update, a cold-cache API latency, or live capture-to-assessment latency. Detailed observations are in `docs/results/replay_summary.md`.

## Current limitations

- Continuous processing and basic rotation handling need validation on our Suricata VM.
- The queue and quota state are in memory; there are no durable offsets or exactly-once guarantees across restarts. Abrupt shutdown can leave queued alerts unprocessed.
- Basic rename and observed truncation are handled. A truncate followed by rapid regrowth beyond the previous position between checks can still be missed. An unfinished old-file fragment is discarded on rotation.
- A provider cooldown can leave results partial or unavailable. Daily or account quotas may require waiting longer than the fallback cooldown.
- We use one assessment consumer. Sustained traffic faster than enrichment fills the queue and delays processing.
- Priorities are manually defined and have not been validated against independently labeled traffic. A Low score with missing data does not establish that traffic is safe.


## Updated pipeline replay validation on Windows

We tested the updated pipeline with the same captured log containing 487 alerts and eight unique public IPs. The first run made 16 successful API requests to populate the cache. We then repeated the replay using those cached results.

| Metric | Initially uncached run | Cached repeat |
|---|---:|---:|
| Alerts processed | 487 | 487 |
| API successes | 16 | 0 |
| API failures | 0 | 0 |
| Cache hits | 958 | 974 |
| Cache misses | 16 | 0 |
| Cache hit rate | 98.4% | 100% |
| Lookups skipped during cooldown | 0 | 0 |
| Maximum queue depth | 485 | 65 |
| Average processing time per alert | 231.37 ms | 1.03 ms |
| Average queue wait | 81,460.54 ms | 30.81 ms |

The first run includes API request spacing and network waits. Queue wait measures time from parsing until processing starts; it is not API response time. These are recording replay observations, not live capture-to-assessment latency or scoring accuracy.

The updated Windows test suite completed with 23 tests passing and one Linux-specific rename test skipped. Continuous processing on the Suricata VM remains to be validated.
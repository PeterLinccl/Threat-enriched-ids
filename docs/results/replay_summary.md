# Captured-log replay observations

## Method and provenance

We recorded these observations in Windows PowerShell before the queue, reader, and cooldown update. They are not results from rerunning the updated code.

- Input: the captured Suricata `logs/eve.json` provided for this project.
- Input inventory: 487 alert events and eight unique public IPs; zero alerts without a public IP.
- Both AbuseIPDB and VirusTotal were queried with real API keys. Results were populated in SQLite through small batches before the full replay. Earlier expired entries were refreshed.
- The full replay then used valid cache entries for every eligible provider check. No real API request was made during that full cached run.
- Provider ratings were obtained during replay preparation, not at the original capture timestamps.

## Recorded full-replay metrics

| Metric | Observed result |
|---|---:|
| alerts | 487 |
| filtered_ips (fields, not distinct addresses) | 487 |
| duplicate_lookups | 0 |
| cache_hits | 974 |
| cache_misses | 0 |
| cache_hit_rate_percent | 100.0 |
| api_successes | 0 |
| api_failures | 0 |
| average_processing_ms | 1.06 |

There was one eligible public IP per alert in this recording, so the run produced 487 assessment records and 974 provider cache accesses. All 487 records had `reputation_status=complete`.

## Assigned priority counts

| Priority | Records |
|---|---:|
| High | 4 |
| Medium | 132 |
| Low | 351 |
| Total | 487 |

All four High records shared IP `103.224.182.211`, signature `ET USER_AGENTS Suspicious User Agent (BlackSun)`, severity 1, and score 70. The observed inputs were AbuseIPDB confidence 0, VirusTotal malicious 2, and suspicious 3. The unchanged active formula gives 40 + 0 + 20 + 10 = 70. The suspicious contribution is capped at 10.

## Earlier five-alert checks

The same five-alert subset covered three public IPs. Its first run made six successful API requests and had four cache hits, with an average processing time of 204.23 ms. Its next run had ten cache hits, no API requests, and an average of 1.04 ms. These are small functional observations, not a repeated performance benchmark.

## Evidence files on the development machine

The local replay workflow specifies these evidence filenames:

- `logs/full_replay_output.txt`
- `logs/full_replay_assessments.csv`

Check the original files on the Windows development machine before publishing a reviewed, sanitized snapshot. This summary contains the reported observations only; it does not reconstruct raw assessment rows.

## Interpretation limits

Priority counts are not ground-truth attack counts or detection accuracy. Updated Windows replay timings are recorded below. We still need the traffic-generation steps, normal versus controlled-test labels, and continuous validation on the Suricata VM.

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
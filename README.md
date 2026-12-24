# Security Incident Response Toolkit

Review exported authentication events locally, produce prioritized findings, and see the evidence behind each recommendation. The toolkit reads event files and produces a report. It does not take action on accounts, sessions, or hosts.

## Quick start

Requires Python 3.10 or newer. No external packages are needed.

```powershell
python incident_detector.py --input-file test_data.json --output-file results.json
python -m unittest test_triage
python -X utf8 test_incident_detector.py
```

Use a JSON object containing an `events` list. Each login needs a timezone-aware ISO 8601 `timestamp`, `source_ip`, `user`, and a `status` of `success` or `failure`. The optional `host` separates activity from different systems. Timestamps are normalized to UTC. Invalid rows are counted and reported by row number.

The detector groups identical source IPs, accounts, and hosts. It identifies repeat successful logins, bursts of three failures within five minutes, successes after a failure burst, and sign-ins outside 06:00–22:59 UTC. Findings are triage leads and should be checked against ordinary account activity. NAT, shared accounts, and shift work can create false positives.

## Import existing telemetry

Input format is detected by extension. Use `--format` if your export uses a different extension.

| Input | Expected format |
| --- | --- |
| `.json` | An array of normalized events or an object with an `events` array |
| `.ndjson`, `.jsonl` | One normalized event per line |
| `.xml` | Windows Security events in Event Viewer XML format. Event IDs 4624 and 4625 map to success and failure. |

For Windows, export only the events you need from Event Viewer or generate XML using authorized `Get-WinEvent` access. The parser uses the target account and source IP and keeps the computer name for correlation. Local-only records without a source address are reported as invalid rows. Keep input and output files in your local case folder.

## Fit and evaluate a login-hour baseline

Pass a reviewed historical export with `--baseline-file history.ndjson`. The toolkit learns the set of UTC login hours for each host and account from at least 12 distinct successful historical events. It uses that profile only on events newer than the training data. The resulting finding contains the observed time and the historical hours for review. Accounts without sufficient history use the fixed UTC rule.

Run `python evaluate.py` for the labeled fixture report. This deliberately small, synthetic set measures regression behavior. It cannot establish field accuracy. The import contract follows Microsoft’s public [4624](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4624) and [4625](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4625) schemas. Validate thresholds with reviewed logs from your own environment before production use.

## Review findings in a browser

Create a self-contained HTML file from an existing report and open it locally. The report shows severity, account, source, time, and a suggested next check.

```powershell
python analyst_report.py --input results.json --output triage.html
```

For a synthetic demo, run `python analyst_report.py --demo 8000` and open `http://127.0.0.1:8000/`. The demo binds to loopback and does not accept uploads.

Read the [analyst runbook](RUNBOOK.md) for case preparation, troubleshooting, and review steps.

<!-- MAD verified demos -->
## Verification and project evidence

The sandbox tests passed. [Read the verification transcript](demo/verification.txt).

![Execution flow based on the files in this milestone](demo/screen-architecture.png)


### Evidence from earlier milestones

- [cli-demo.webm](demo/cli-demo.webm)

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

<!-- MAD verified demos -->
## Verification and project evidence

The sandbox tests passed. [Read the verification transcript](demo/verification.txt).


### Evidence from earlier milestones

- [cli-demo.webm](demo/cli-demo.webm)
- [screen-cli.png](demo/screen-cli.png)

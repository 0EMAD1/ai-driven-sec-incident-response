# Analyst runbook

## Prepare the case

1. Export authentication events from systems you are authorized to investigate. Bound the export to the case window.
2. Keep original exports separate from derived results. The toolkit writes only the requested output.
3. Choose a known-good historical export if you want account-specific login hours. Use history ending before the case begins. Avoid fitting the baseline on the incident under investigation.
4. Treat normalized logs and HTML reports as sensitive. They may contain account names, machine names, addresses, and UTC timestamps.

## Analyze an export

```powershell
python incident_detector.py --input-file case-events.xml --output-file results.json
python analyst_report.py --input results.json --output triage.html
```

Open `triage.html` in a browser. Start with high severity and read the correlated account, host, and address. For a success after failures, compare the source events, review other signs of compromise, and confirm the sign-in through your incident process before taking action. For an unfamiliar login hour, check the user's actual schedule and whether the profile is representative.

## Investigate gaps

| Symptom | Check |
| --- | --- |
| Report lists invalid rows | Check timestamps for a timezone, user identity, and source address. Windows logs for local activity can omit a remote address. |
| A known login produced no finding | Verify its event type, host, account, and whether it crossed a rule threshold. Success and failure bursts are evaluated separately. |
| Several systems share an IP | Include the host in normalized events. NAT and proxies can hide distinctions between users. |
| A shift worker gets nighttime alerts | Fit reviewed history for that account and host, or interpret the default UTC rule against the worker's schedule. |
| Input exceeds 16 MiB | Export smaller bounded time ranges. Keep related events in the same range because a run cannot correlate separate input files. |

## Validate a change

```powershell
python -m unittest discover
python -X utf8 test_incident_detector.py
python evaluate.py
```

The tool neither changes accounts nor contacts network services. Its findings are triage suggestions. The built-in fixture results measure regression behavior and do not establish a production detection rate.

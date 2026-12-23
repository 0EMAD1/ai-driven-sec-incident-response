# AI-Driven Security Incident Response Toolkit

## Problem

Security incidents require rapid detection, analysis, and response to minimize damage. Traditional approaches often lack automation and AI assistance for timely incident handling.

## Solution

This toolkit provides an offline solution that uses AI models to detect anomalies and automate initial responses to security incidents.

## Quick Start

```bash
python incident_detector.py --input-file test_data.json --output-file results.json
```

## Features

- Automated detection of anomalous behavior patterns
- Initial response suggestions based on detected incidents
- Offline operation with no internet dependency
- Synthetic data testing capabilities

## Architecture

The toolkit consists of:
1. Data ingestion module for parsing security logs and events
2. AI model for anomaly detection
3. Response engine that suggests actions based on detected incidents
4. Output formatter for generating incident reports

## Tradeoffs

- Offline operation limits access to real-time threat intelligence
- Synthetic data testing may not fully represent real-world scenarios
- AI models are pre-trained and cannot be updated in the offline environment

## Limits

- Only supports JSON-formatted security event data
- No integration with live security tools or APIs
- Limited to predefined incident types

## Test Instructions

```bash
python -m pytest test_incident_detector.py -v
```

## Example Usage

```python
from incident_detector import detect_incidents

data = {
    "events": [
        {"timestamp": "2026-12-23T10:00:00Z", "source_ip": "192.168.1.100", "user": "admin", "action": "login", "status": "success"},
        {"timestamp": "2026-12-23T10:05:00Z", "source_ip": "192.168.1.100", "user": "admin", "action": "login", "status": "success"}
    ]
}

incidents = detect_incidents(data)
print(incidents)
```

<!-- MAD verified demos -->
## Verified demonstrations

These screenshots and recordings are captured from the actual running project during sandbox verification.

**Verification:** All configured tests and the demonstration completed successfully. [View the test transcript](demo/verification.txt).

- [Watch the recorded demonstration](demo/cli-demo.webm)
![Verified demonstration: screen-cli](demo/screen-cli.png)

- [terminal.txt](demo/terminal.txt)

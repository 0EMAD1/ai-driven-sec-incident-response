"""Render an offline analyst report from the detector's JSON output."""

import argparse
from collections import Counter
from html import escape
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path

from evaluate import fixtures
from incident_detector import IncidentDetector

SEVERITY = ("high", "medium", "low")
STYLE = """
:root{font:17px system-ui;color:#172332;background:#edf1f1}
*{box-sizing:border-box}main{max-width:1030px;margin:auto;padding:44px 28px 72px}
h1{font-size:clamp(2.2rem,5vw,3.6rem);letter-spacing:-.055em;margin:0}
p{line-height:1.5;color:#46566b}.subtitle{margin:8px 0 26px}
.metrics{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:10px;margin:0 0 25px}
.metric,article{padding:18px;background:white;border:1px solid #ccd6d8;border-radius:15px}
.metric strong{display:block;font-size:1.9rem;color:#20473f}.metric span{color:#46566b}
.filters{display:flex;gap:8px;flex-wrap:wrap;margin:16px 0}
.filter{position:absolute;width:1px;height:1px;opacity:0}
label{cursor:pointer;padding:9px 16px;border:1px solid #a5b9b5;border-radius:999px}
#all:checked~.filters [for=all],#high:checked~.filters [for=high],
#medium:checked~.filters [for=medium],#low:checked~.filters [for=low]{background:#1a453b;color:white}
#all:focus-visible~.filters [for=all],#high:focus-visible~.filters [for=high],
#medium:focus-visible~.filters [for=medium],#low:focus-visible~.filters [for=low]{outline:3px solid #456962;outline-offset:3px}
#high:checked~.cards article:not(.high),#medium:checked~.cards article:not(.medium),
#low:checked~.cards article:not(.low){display:none}
.cards{display:grid;gap:12px}
.cards:not(:has(article:not([hidden]))) .empty{display:block}.empty{display:none}
#high:checked~.cards:not(:has(.high)) .empty,#medium:checked~.cards:not(:has(.medium)) .empty,
#low:checked~.cards:not(:has(.low)) .empty{display:block}
h2{margin:0 0 6px;font-size:1.2rem}article p{margin:8px 0}small{color:#46566b;overflow-wrap:anywhere}
.tag{font-size:.75rem;font-weight:700;display:inline-block;margin-bottom:8px;text-transform:uppercase}
.high .tag{color:#9b2831}.medium .tag{color:#825d15}.low .tag{color:#28597a}
"""


def render(report, context="Authentication event export"):
    metrics = (("Rows read", report.get("events_read", 0)), ("Unique logins", report.get("valid_logins", 0)),
               ("Findings", len(report["incidents"])), ("Invalid rows", len(report.get("rejected", []))))
    counts = Counter(item["severity"] for item in report["incidents"])
    filters = [("all", "All"), *((level, f"{level.title()} · {counts[level]}") for level in SEVERITY)]
    cards = []
    for finding in sorted(report["incidents"], key=lambda item: (SEVERITY.index(item["severity"]), item["timestamp"])):
        details = finding["details"]
        evidence = " · ".join(str(value) for value in (details["user"], details["ip"], details.get("host"), finding["timestamp"]) if value)
        cards.append(f'<article class="{escape(finding["severity"])}"><span class="tag">{escape(finding["severity"])}</span>'
                     f'<h2>{escape(finding["description"])}</h2><small>{escape(evidence)}</small>'
                     f'<p>{escape(finding["suggested_action"])}</p></article>')
    summary = "".join(f'<div class="metric"><strong>{escape(str(value))}</strong><span>{label}</span></div>'
                      for label, value in metrics)
    controls = "".join(f'<input class="filter" type="radio" name="filter" id="{name}"'
                       f' {"checked" if name == "all" else ""}>' for name, _ in filters)
    labels = "".join(f'<label for="{name}">{label}</label>' for name, label in filters)
    return ('<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width">'
            '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'">'
            f'<title>Authentication triage</title><style>{STYLE}</style><main><h1>Authentication triage</h1>'
            f'<p class="subtitle">{escape(context)}</p><div class="metrics">{summary}</div>{controls}'
            f'<div class="filters">{labels}</div><section class="cards" aria-label="Findings">{"".join(cards)}'
            '<p class="empty">No findings match this filter.</p></section></main></html>')


def serve_demo(port, source=None):
    if source:
        from event_inputs import load_events
        report = IncidentDetector().analyze(load_events(source))
    else:
        _, cases = fixtures()
        events = list(cases[2][1])
        events.append({**events[-1], "timestamp": events[-1]["timestamp"].replace("02:02", "02:03"), "status": "success"})
        report = IncidentDetector().analyze({"events": events})
    page = render(report, "Synthetic authentication exercise").encode()

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path != "/":
                return self.send_error(404)
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(page)))
            self.end_headers()
            self.wfile.write(page)

    with HTTPServer(("127.0.0.1", port), Handler) as server:
        server.serve_forever()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input")
    parser.add_argument("--output")
    parser.add_argument("--demo", type=int, metavar="PORT")
    parser.add_argument("--demo-events", help="An offline export for the local demonstration")
    options = parser.parse_args()
    if options.demo is not None:
        serve_demo(options.demo, options.demo_events)
    elif options.input and options.output:
        source = Path(options.input)
        target = Path(options.output)
        if source.resolve() == target.resolve():
            parser.error("output must be separate from the source report")
        target.write_text(render(json.loads(source.read_text(encoding="utf-8-sig"))), encoding="utf-8")
    else:
        parser.error("provide --input and --output, or --demo PORT")

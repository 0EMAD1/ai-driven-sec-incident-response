"""Read bounded, offline authentication exports."""

import json
from pathlib import Path
from xml.etree import ElementTree

MAX_BYTES = 16 * 1024 * 1024
WINDOWS = "{http://schemas.microsoft.com/win/2004/08/events/event}"


def _windows_events(text):
    if "<!DOCTYPE" in text.upper() or "<!ENTITY" in text.upper():
        raise ValueError("Windows event exports must not contain DTDs or entities")
    root = ElementTree.fromstring(text)
    if root.tag == WINDOWS + "Event":
        records = [root]
    elif root.tag in ("Events", WINDOWS + "Events"):
        records = root.findall(WINDOWS + "Event")
    else:
        raise ValueError("expected a Windows Event or Events export")
    for record in records:
        system = record.find(WINDOWS + "System")
        if system is None:
            yield {}
            continue
        event_id = system.findtext(WINDOWS + "EventID")
        if event_id not in ("4624", "4625"):
            continue
        fields = {node.get("Name"): node.text for node in record.findall(f"{WINDOWS}EventData/{WINDOWS}Data")}
        clock = system.find(WINDOWS + "TimeCreated")
        user = fields.get("TargetUserName")
        domain = fields.get("TargetDomainName")
        if user and domain and domain != "-":
            user = f"{domain}\\{user}"
        yield {"timestamp": clock.get("SystemTime") if clock is not None else None,
               "source_ip": fields.get("IpAddress"), "user": user,
               "host": system.findtext(WINDOWS + "Computer", ""),
               "status": "success" if event_id == "4624" else "failure"}


def load_events(path, kind="auto"):
    source = Path(path)
    with source.open("rb") as stream:
        raw = stream.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise ValueError("input exceeds 16 MiB")
    text = raw.decode("utf-16" if raw.startswith((b"\xff\xfe", b"\xfe\xff")) else "utf-8-sig")
    if kind == "auto":
        kind = {".xml": "windows-xml", ".ndjson": "ndjson", ".jsonl": "ndjson"}.get(source.suffix.lower(), "json")
    if kind == "windows-xml":
        try:
            return {"events": list(_windows_events(text))}
        except ElementTree.ParseError as exc:
            raise ValueError("invalid Windows event XML") from exc
    if kind == "ndjson":
        events = []
        for line in text.splitlines():
            if line.strip():
                try:
                    events.append(json.loads(line))
                except ValueError:
                    events.append(None)
        return {"events": events}
    result = json.loads(text)
    if not isinstance(result, (list, dict)):
        raise ValueError("JSON input must be an object or an array of events")
    return {"events": result} if isinstance(result, list) else result

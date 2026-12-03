#!/usr/bin/env python3
"""Batch-ingest phase-based JSON, XML, and text datasets into Splunk HEC."""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import re
import ssl
import sys
import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
import uuid
from pathlib import Path
from typing import Any, Iterator


DEFAULT_BATCH_BYTES = 512 * 1024
XML_READ_BYTES = 256 * 1024
RETRYABLE_HTTP_CODES = {429, 500, 502, 503, 504}


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Ingest every file under each phase's data/ directory. "
            "Events are tagged with dataset_phase and dataset_file."
        )
    )
    parser.add_argument(
        "--root",
        type=Path,
        default=Path(__file__).resolve().parent,
        help="A phase directory or a directory containing phase directories.",
    )
    parser.add_argument(
        "--phase",
        action="append",
        help="Only ingest this phase directory name; may be supplied more than once.",
    )
    parser.add_argument(
        "--hec-url",
        default=os.environ.get("SPLUNK_HEC_URL"),
        help="Splunk HEC URL (or base URL); defaults to SPLUNK_HEC_URL.",
    )
    parser.add_argument(
        "--token-env",
        default="SPLUNK_HEC_TOKEN",
        help="Environment variable holding the HEC token (default: SPLUNK_HEC_TOKEN).",
    )
    parser.add_argument(
        "--index",
        default=os.environ.get("SPLUNK_HEC_INDEX", "main"),
        help="Destination index (default: SPLUNK_HEC_INDEX or main).",
    )
    parser.add_argument(
        "--batch-bytes",
        type=int,
        default=DEFAULT_BATCH_BYTES,
        help=f"Maximum approximate HTTP batch size (default: {DEFAULT_BATCH_BYTES}).",
    )
    parser.add_argument("--timeout", type=float, default=30.0, help="HTTP timeout in seconds.")
    parser.add_argument("--retries", type=int, default=5, help="Retries for transient HEC errors.")
    tls_options = parser.add_mutually_exclusive_group()
    tls_options.add_argument(
        "--ca-cert",
        type=Path,
        help="Optional CA certificate file for a private/self-managed Splunk certificate.",
    )
    tls_options.add_argument(
        "--insecure-skip-tls-verify",
        action="store_true",
        help="Skip HTTPS certificate and hostname verification (unsafe; use only on trusted networks).",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="List files and sizes without connecting to Splunk.",
    )
    args = parser.parse_args()
    if args.batch_bytes < 1:
        parser.error("--batch-bytes must be positive")
    if args.timeout <= 0:
        parser.error("--timeout must be positive")
    if args.retries < 0:
        parser.error("--retries cannot be negative")
    return args


def find_phase_dirs(root: Path) -> list[Path]:
    root = root.resolve()
    if (root / "data").is_dir():
        return [root]
    if not root.is_dir():
        raise FileNotFoundError(f"Dataset root does not exist or is not a directory: {root}")

    candidates = []
    for child in sorted(root.iterdir()):
        if not child.is_dir() or child.name.startswith("."):
            continue
        if (
            (child / "data").is_dir()
            or (child / "GENERATION_MANIFEST.json").is_file()
            or (child / "RESOLVED_SCENARIO.yaml").is_file()
        ):
            candidates.append(child)
    if not candidates:
        raise ValueError(f"No phase directories found under {root}")
    return candidates


def files_in_phase(phase_dir: Path) -> list[Path]:
    data_dir = phase_dir / "data"
    if not data_dir.is_dir():
        return []
    return sorted(path for path in data_dir.rglob("*") if path.is_file())


def get_format(path: Path) -> str:
    name = path.name.lower()
    if name == "ecar.json":
        return "ecar"
    if name in {"conn.json", "dns.json", "http.json"}:
        return f"zeek_{path.stem}"
    if name == "windows_event_security.xml":
        return "windows_event_security"
    if name == "windows_event_sysmon.xml":
        return "windows_event_sysmon"
    if name.endswith(".bash_history"):
        return "bash_history"
    if path.suffix.lower() == ".log":
        return "syslog"
    if path.suffix.lower() == ".json":
        return "json"
    if path.suffix.lower() == ".xml":
        return "xml"
    return path.suffix.lower().lstrip(".") or "text"


def event_time(value: Any) -> float | None:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, (int, float)):
        numeric = float(value)
        return numeric / 1000 if abs(numeric) >= 100_000_000_000 else numeric
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        numeric = float(value)
        return numeric / 1000 if abs(numeric) >= 100_000_000_000 else numeric
    except ValueError:
        pass
    try:
        parsed = dt.datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=dt.timezone.utc)
    return parsed.timestamp()


def json_event_time(event: dict[str, Any]) -> float | None:
    for key in ("timestamp_ms", "ts", "timestamp", "time", "@timestamp"):
        if key in event:
            timestamp = event_time(event[key])
            if timestamp is not None:
                return timestamp
    return None


def flatten_json_fields(
    event_fields: dict[str, Any],
    payload: dict[str, Any],
    prefix: str = "",
) -> None:
    for key, value in payload.items():
        field_name = f"{prefix}.{key}" if prefix else key
        if isinstance(value, dict):
            flatten_json_fields(event_fields, value, field_name)
        elif isinstance(value, list):
            event_fields.setdefault(field_name, value)
            event_fields.setdefault(key, value)
        else:
            event_fields.setdefault(field_name, value)
            event_fields.setdefault(key, value)


def make_event(
    payload: Any,
    phase: str,
    relative_file: str,
    data_format: str,
) -> dict[str, Any]:
    if isinstance(payload, dict):
        event = payload.copy()
    else:
        event = {"raw_event": payload}
    event["dataset_phase"] = phase
    event["dataset_file"] = relative_file
    event["dataset_format"] = data_format
    return event


def iter_json_records(
    path: Path,
    phase: str,
    relative_file: str,
    data_format: str,
) -> Iterator[tuple[dict[str, Any], float | None]]:
    with path.open("r", encoding="utf-8") as source:
        for line_number, line in enumerate(source, start=1):
            if not line.strip():
                continue
            try:
                payload = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"{path}:{line_number}: invalid JSON: {exc.msg}") from exc
            timestamp = json_event_time(payload) if isinstance(payload, dict) else None
            if isinstance(payload, dict):
                event_fields = payload.copy()
                flatten_json_fields(event_fields, payload)
                payload = event_fields
            yield make_event(payload, phase, relative_file, data_format), timestamp


def local_name(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def xml_event_time(node: ET.Element) -> float | None:
    for element in node.iter():
        if local_name(element.tag) == "TimeCreated":
            timestamp = event_time(element.attrib.get("SystemTime"))
            if timestamp is not None:
                return timestamp
    return None


def add_xml_field(event: dict[str, Any], name: str, value: str) -> None:
    if name not in event:
        event[name] = value
    elif isinstance(event[name], list):
        event[name].append(value)
    else:
        event[name] = [event[name], value]


def parse_windows_event(node: ET.Element) -> dict[str, Any]:
    fields: dict[str, Any] = {"raw_event": ET.tostring(node, encoding="unicode")}
    for section in node:
        section_name = local_name(section.tag)
        if section_name == "System":
            for element in section:
                name = local_name(element.tag)
                if name == "Provider":
                    for attr, value in element.attrib.items():
                        add_xml_field(fields, f"Provider_{attr}", value)
                elif name == "TimeCreated":
                    value = element.attrib.get("SystemTime")
                    if value is not None:
                        add_xml_field(fields, "TimeCreated", value)
                elif name == "Execution":
                    for attr, value in element.attrib.items():
                        add_xml_field(fields, f"Execution_{attr}", value)
                elif element.attrib:
                    for attr, value in element.attrib.items():
                        add_xml_field(fields, f"{name}_{attr}", value)
                elif element.text and element.text.strip():
                    add_xml_field(fields, name, element.text.strip())
        elif section_name == "EventData":
            for element in section:
                name = element.attrib.get("Name", local_name(element.tag))
                add_xml_field(fields, name, element.text or "")
    return fields


def iter_xml_records(
    path: Path,
    phase: str,
    relative_file: str,
    data_format: str,
) -> Iterator[tuple[dict[str, Any], float | None]]:
    parser = ET.XMLPullParser(events=("end",))
    parser.feed("<DatasetEvents>")
    with path.open("rb") as source:
        while chunk := source.read(XML_READ_BYTES):
            parser.feed(chunk)
            for _, node in parser.read_events():
                if local_name(node.tag) != "Event":
                    continue
                timestamp = xml_event_time(node)
                event = make_event(parse_windows_event(node), phase, relative_file, data_format)
                yield event, timestamp
                node.clear()
    parser.feed("</DatasetEvents>")
    for _, node in parser.read_events():
        if local_name(node.tag) == "Event":
            timestamp = xml_event_time(node)
            yield (
                make_event(parse_windows_event(node), phase, relative_file, data_format),
                timestamp,
            )
            node.clear()
    parser.close()


def iter_text_records(
    path: Path,
    phase: str,
    relative_file: str,
    data_format: str,
) -> Iterator[tuple[dict[str, Any], float | None]]:
    pending_timestamp: float | None = None
    with path.open("r", encoding="utf-8") as source:
        for line in source:
            text = line.rstrip("\r\n")
            if not text.strip():
                continue
            if data_format == "bash_history" and text.startswith("#"):
                pending_timestamp = event_time(text[1:])
                continue
            timestamp = pending_timestamp
            pending_timestamp = None
            if data_format == "syslog":
                match = re.search(r"<\d+>\d+\s+(\S+)", text)
                if match:
                    timestamp = event_time(match.group(1))
                syslog_match = re.match(
                    r"<(?P<pri>\d+)>(?P<version>\d+)\s+"
                    r"(?P<timestamp>\S+)\s+"
                    r"(?P<host>\S+)\s+"
                    r"(?P<app>\S+)\s+"
                    r"(?P<procid>\S+)\s+"
                    r"(?P<msgid>\S+)\s+"
                    r"(?P<structured_data>\S+)"
                    r"(?:\s+(?P<message>.*))?$",
                    text,
                )
                event_fields: dict[str, Any] = {"raw_event": text}
                if syslog_match:
                    event_fields.update(
                        {
                            "syslog_priority": int(syslog_match.group("pri")),
                            "syslog_version": int(syslog_match.group("version")),
                            "syslog_timestamp": syslog_match.group("timestamp"),
                            "syslog_host": syslog_match.group("host"),
                            "syslog_app": syslog_match.group("app"),
                            "syslog_procid": syslog_match.group("procid"),
                            "syslog_msgid": syslog_match.group("msgid"),
                            "syslog_structured_data": syslog_match.group("structured_data"),
                        }
                    )
                    message = syslog_match.group("message")
                    if message:
                        try:
                            payload = json.loads(message)
                        except json.JSONDecodeError:
                            payload = None
                        if isinstance(payload, dict):
                            for key, value in payload.items():
                                if key != "raw_event":
                                    event_fields[key] = value
                            flatten_json_fields(event_fields, payload)
                        elif payload is not None:
                            event_fields["syslog_message"] = payload
                        else:
                            event_fields["syslog_message"] = message
                yield (
                    make_event(event_fields, phase, relative_file, data_format),
                    timestamp,
                )
                continue
            yield (
                make_event({"raw_event": text}, phase, relative_file, data_format),
                timestamp,
            )


def iter_file_events(
    path: Path,
    phase_dir: Path,
) -> Iterator[tuple[dict[str, Any], float | None]]:
    data_dir = phase_dir / "data"
    relative_file = path.relative_to(data_dir).as_posix()
    data_format = get_format(path)
    if path.suffix.lower() == ".json":
        yield from iter_json_records(path, phase_dir.name, relative_file, data_format)
    elif path.suffix.lower() == ".xml":
        yield from iter_xml_records(path, phase_dir.name, relative_file, data_format)
    else:
        yield from iter_text_records(path, phase_dir.name, relative_file, data_format)


def make_hec_url(url: str) -> str:
    url = url.rstrip("/")
    if url.endswith("/services/collector/event"):
        return url
    return f"{url}/services/collector/event"


def create_ssl_context(ca_cert: Path | None, skip_verification: bool) -> ssl.SSLContext:
    if skip_verification:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        return context
    return ssl.create_default_context(cafile=str(ca_cert) if ca_cert else None)


def encode_hec_event(
    event: dict[str, Any],
    timestamp: float | None,
    phase_dir: Path,
    path: Path,
    index: str,
) -> bytes:
    relative_file = path.relative_to(phase_dir / "data").as_posix()
    envelope: dict[str, Any] = {
        "host": relative_file.split("/", 1)[0],
        "source": f"dataset/{phase_dir.name}/{relative_file}",
        "sourcetype": "_json",
        "index": index,
        "event": event,
    }
    if timestamp is not None:
        envelope["time"] = timestamp
    return json.dumps(envelope, ensure_ascii=False, separators=(",", ":")).encode(
        "utf-8"
    ) + b"\n"


def iter_batches(
    path: Path,
    phase_dir: Path,
    index: str,
    batch_bytes: int,
) -> Iterator[tuple[bytes, int]]:
    batch: list[bytes] = []
    size = 0
    count = 0
    for event, timestamp in iter_file_events(path, phase_dir):
        encoded = encode_hec_event(event, timestamp, phase_dir, path, index)
        if batch and size + len(encoded) > batch_bytes:
            yield b"".join(batch), count
            batch, size, count = [], 0, 0
        batch.append(encoded)
        size += len(encoded)
        count += 1
        if size >= batch_bytes:
            yield b"".join(batch), count
            batch, size, count = [], 0, 0
    if batch:
        yield b"".join(batch), count


def post_batch(
    url: str,
    token: str,
    channel_id: str,
    body: bytes,
    timeout: float,
    retries: int,
    ssl_context: ssl.SSLContext,
) -> None:
    request = urllib.request.Request(
        url,
        data=body,
        headers={
            "Authorization": f"Splunk {token}",
            "Content-Type": "application/json",
            "X-Splunk-Request-Channel": channel_id,
        },
        method="POST",
    )
    for attempt in range(retries + 1):
        try:
            with urllib.request.urlopen(
                request, timeout=timeout, context=ssl_context
            ) as response:
                result = json.loads(response.read().decode("utf-8"))
            if result.get("code") != 0:
                raise RuntimeError(f"HEC rejected batch: {result}")
            return
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", errors="replace")
            if exc.code not in RETRYABLE_HTTP_CODES or attempt == retries:
                raise RuntimeError(
                    f"HEC returned HTTP {exc.code}: {detail}"
                ) from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            if attempt == retries:
                raise RuntimeError(f"Could not send batch to HEC: {exc}") from exc
        delay = min(2**attempt, 30)
        print(f"  Temporary HEC error; retrying in {delay}s.", file=sys.stderr)
        time.sleep(delay)


def main() -> int:
    args = parse_args()
    phases = find_phase_dirs(args.root)
    requested_phases = set(args.phase or [])
    known_names = {phase.name for phase in phases}
    unknown_phases = requested_phases - known_names
    if unknown_phases:
        raise ValueError(
            "Unknown phase(s): "
            + ", ".join(sorted(unknown_phases))
            + ". Available phase directories: "
            + ", ".join(sorted(known_names))
        )
    if requested_phases:
        phases = [phase for phase in phases if phase.name in requested_phases]

    selected_files: list[tuple[Path, Path]] = []
    for phase_dir in phases:
        files = files_in_phase(phase_dir)
        if not files:
            print(f"Skipping {phase_dir.name}: no data/ files found.")
            continue
        selected_files.extend((phase_dir, path) for path in files)

    if not selected_files:
        raise ValueError("No data files found for the selected phase(s).")
    if args.dry_run:
        total_bytes = sum(path.stat().st_size for _, path in selected_files)
        print(
            f"Dry run: {len(selected_files)} files across "
            f"{len({phase.name for phase, _ in selected_files})} phase(s), "
            f"{total_bytes:,} bytes."
        )
        for phase_dir, path in selected_files:
            print(
                f"  {phase_dir.name}: "
                f"{path.relative_to(phase_dir / 'data').as_posix()} "
                f"({path.stat().st_size:,} bytes)"
            )
        return 0

    if not args.hec_url:
        raise ValueError("Provide --hec-url or set SPLUNK_HEC_URL.")
    token = os.environ.get(args.token_env)
    if not token:
        raise ValueError(f"Set the HEC token in environment variable {args.token_env}.")
    ssl_context = create_ssl_context(args.ca_cert, args.insecure_skip_tls_verify)
    if args.insecure_skip_tls_verify:
        print(
            "WARNING: HTTPS certificate and hostname verification are disabled; "
            "the HEC token and data could be intercepted.",
            file=sys.stderr,
        )
    url = make_hec_url(args.hec_url)
    channel_id = str(uuid.uuid4())

    total_events = 0
    for phase_dir, path in selected_files:
        file_events = 0
        try:
            for body, event_count in iter_batches(
                path, phase_dir, args.index, args.batch_bytes
            ):
                post_batch(
                    url,
                    token,
                    channel_id,
                    body,
                    args.timeout,
                    args.retries,
                    ssl_context,
                )
                file_events += event_count
                total_events += event_count
        except Exception as exc:
            raise RuntimeError(
                f"Failed while ingesting {phase_dir.name}/"
                f"{path.relative_to(phase_dir / 'data').as_posix()} "
                f"after {file_events} events from that file: {exc}"
            ) from exc
        print(f"Uploaded {file_events:,} events: {phase_dir.name}/{path.name}")

    print(f"Done. Uploaded {total_events:,} events to index={args.index}.")
    print(
        "Search a phase with: "
        f'index={args.index} sourcetype=_json dataset_phase="<phase-directory-name>"'
    )
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (FileNotFoundError, ValueError, RuntimeError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        raise SystemExit(1) from exc

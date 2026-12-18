"""Streaming adapter for DARPA E5 CDM20 gzip-compressed Avro containers."""

from __future__ import annotations

import gzip
import re
from collections import Counter
from collections.abc import Iterator
from pathlib import Path
from uuid import UUID

from .decode import NULL_UUID
from .objects import SubjectRec

_NAMESPACE = "com.bbn.tc.schema.avro.cdm20"
_SCHEMA_NAME = f"{_NAMESPACE}.TCCDMDatum"
_UNION_UUID = f"{_NAMESPACE}.UUID"
_INVALID_TEXT = re.compile(r"[\ud800-\udfff]")


def _uuid(value: object) -> str:
    return str(UUID(bytes=value)).upper() if isinstance(value, bytes) and len(value) == 16 else ""


def _uuid_union(value: object) -> dict[str, str] | None:
    if not isinstance(value, tuple) or len(value) != 2 or value[0] != _UNION_UUID:
        return None
    text = _uuid(value[1])
    return {_UNION_UUID: text} if text and text != NULL_UUID else None


def _text(value: object, field: str, omissions: Counter[str]) -> object:
    if isinstance(value, str) and not value.isascii() and _INVALID_TEXT.search(value):
        omissions[field] += 1
        return None
    return value


def _properties(value: object, field: str, omissions: Counter[str]) -> dict:
    if not value:
        return {}
    result = {}
    for name, item in value.items():
        if _text(name, f"{field}.key", omissions) is None:
            continue
        clean = _text(item, f"{field}.{name}", omissions)
        if clean is not None:
            result[name] = clean
    return {"map": result}


def _normalize(kind: str, body: dict, host: str, omissions: Counter[str]) -> None:
    """Adapt native Avro values to the shapes consumed by the shared CDM mapper."""
    if "uuid" in body:
        value = body["uuid"]
        if isinstance(value, tuple):
            value = value[1]
        body["uuid"] = _uuid(value)
    body["hostId"] = host
    for field in ("subject", "predicateObject", "predicateObject2", "parentSubject", "localPrincipal"):
        if field in body:
            body[field] = _uuid_union(body[field])
    if "properties" in body:
        body["properties"] = _properties(body["properties"], f"{kind}.properties", omissions)
    for field in ("hostName", "cmdLine", "predicateObjectPath", "predicateObject2Path", "localAddress", "remoteAddress"):
        if field in body:
            body[field] = _text(body[field], f"{kind}.{field}", omissions)
    base = body.get("baseObject")
    if isinstance(base, dict):
        base["hostId"] = host
        base["properties"] = _properties(base.get("properties"), f"{kind}.baseObject.properties", omissions)


def _records(paths: tuple[str, ...]) -> Iterator[tuple[int, str, int, dict, str]]:
    try:
        from fastavro import reader
    except ImportError as exc:
        raise ValueError("CDM20 needs fastavro (see requirements.txt)") from exc

    host_bytes = None
    host = ""
    for index, archive in enumerate(paths):
        path = Path(archive)
        with gzip.open(path, "rb") as handle:
            records = reader(handle, return_record_name=True, handle_unicode_errors="surrogateescape")
            if records.writer_schema.get("name") != _SCHEMA_NAME:
                raise ValueError(f"{path.name}: expected the CDM20 TCCDMDatum Avro schema")
            for ordinal, envelope in enumerate(records, 1):
                source = envelope["hostId"]
                if host_bytes is None:
                    host = _uuid(source)
                    if not host or host == NULL_UUID:
                        raise ValueError(f"{path.name}:{ordinal}: missing original host UUID")
                    host_bytes = source
                elif source != host_bytes:
                    raise ValueError(f"{path.name}:{ordinal}: CDM20 import expects a single source host")
                yield index, path.name, ordinal, envelope, host


def iter_avro(
    paths: tuple[str, ...],
    first_ns: int | None,
    last_ns: int | None,
    omissions: Counter[str],
) -> Iterator[tuple[int, str, int, tuple[str, dict], str]]:
    """Yield original file names and 1-based Avro record ordinals in input order."""
    for index, member, ordinal, envelope, host in _records(paths):
        full_kind, body = envelope["datum"]
        kind = full_kind.rsplit(".", 1)[-1]
        is_pipe_creation = (kind == "Event" and body["type"] == "EVENT_OTHER"
                            and envelope.get("source") == "SOURCE_LINUX_THEIA"
                            and (body.get("properties") or {}).get("name") == "pipe")
        if is_pipe_creation:
            body["_theia_pipe_creation"] = True
        if kind != "Event" or is_pipe_creation or _in_window(body["timestampNanos"], first_ns, last_ns):
            _normalize(kind, body, host, omissions)
        yield index, member, ordinal, (kind, body), host


def _in_window(timestamp: int, first_ns: int | None, last_ns: int | None) -> bool:
    return (first_ns is None or timestamp >= first_ns) and (last_ns is None or timestamp <= last_ns)


def _raw_reference(value) -> bytes | None:
    if isinstance(value, tuple) and value[0] == _UNION_UUID and any(value[1]):
        return value[1]
    return None


def recover_trace_subjects(
    paths: tuple[str, ...], first_ns: int | None, last_ns: int | None,
) -> tuple[dict[str, SubjectRec], dict[str, dict]]:
    """Corroborate missing TRACE process IDs using a parent event and its child definition."""
    subjects = set()
    parents = {}
    creations = []
    for _, member, line, envelope, host in _records(paths):
        tag, body = envelope['datum']
        if tag.endswith('.Subject'):
            subjects.add(body['uuid'])
            if envelope.get('source') == 'SOURCE_LINUX_SYSCALL_TRACE':
                parent = _raw_reference(body.get('parentSubject'))
                ppid = (body.get('properties') or {}).get('ppid', '')
                if parent is not None and ppid.isascii() and ppid.isdecimal():
                    parents[body['uuid']] = (parent, int(ppid), member, line)
            continue
        if (not tag.endswith('.Event') or envelope.get('source') != 'SOURCE_LINUX_SYSCALL_TRACE'
                or body['type'] not in {'EVENT_CLONE', 'EVENT_FORK', 'EVENT_VFORK'}
                or not _in_window(body['timestampNanos'], first_ns, last_ns)):
            continue
        parent, child = (_raw_reference(body.get(field)) for field in ('subject', 'predicateObject'))
        thread = body.get('threadId')
        if parent is not None and child is not None and parent != child and thread is not None and thread > 0:
            creations.append((parent, child, thread, host, member, line))

    candidates = {}
    conflicts = set()
    for parent, child, thread, host, member, line in creations:
        child_record = parents.get(child)
        if parent in subjects or child_record is None or child_record[:2] != (parent, thread):
            continue
        key = _uuid(parent)
        if key in candidates and candidates[key]['pid'] != thread:
            conflicts.add(key)
        candidates.setdefault(key, {'pid': thread, 'host': host, 'event_member': member, 'event_line': line,
                                    'child_member': child_record[2], 'child_line': child_record[3],
                                    'child_uuid': _uuid(child)})
    for key in conflicts:
        candidates.pop(key, None)
    restored = {key: SubjectRec(uuid=key, host_id=proof['host'], pid=proof['pid']) for key, proof in candidates.items()}
    return restored, candidates

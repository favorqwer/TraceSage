import csv
import gzip
import sys
import tempfile
import unittest
from pathlib import Path
from uuid import UUID

from fastavro import writer

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from provenance.adapters.cdm.mapping import EventTable  # noqa: E402
from provenance.adapters.cdm.run import CdmRunOptions, run_cdm  # noqa: E402
from provenance.adapters.tsg_writer import TSGGraphWriter  # noqa: E402
from provenance.core.options import EmitOptions, GraphLimits  # noqa: E402
from provenance.graph.store import GraphStore  # noqa: E402
from parser.tsg_format import TSGReader  # noqa: E402


def record(name, fields):
    return {"type": "record", "name": name, "fields": [
        {"name": field, "type": schema} for field, schema in fields
    ]}


PROPS = {"type": "map", "values": "string"}
SCHEMA = record("com.bbn.tc.schema.avro.cdm20.TCCDMDatum", [
    ("datum", [
        record("Event", [("uuid", {"type": "fixed", "name": "UUID", "size": 16}),
                         ("type", "string"), ("subject", ["null", "UUID"]),
                         ("predicateObject", ["null", "UUID"]), ("timestampNanos", "long"),
                         ("predicateObjectPath", ["null", "string"]),
                         ("size", ["null", "long"]), ("threadId", ["null", "int"]),
                         ("properties", ["null", PROPS])]),
        record("Subject", [("uuid", "UUID"), ("cid", "int"), ("startTimestampNanos", "long"),
                           ("parentSubject", ["null", "UUID"]),
                           ("properties", ["null", PROPS])]),
        record("FileObject", [("uuid", "UUID"), ("type", "string"),
                              ("baseObject", record("AbstractObject", [("properties", ["null", PROPS])]))]),
        record("UnnamedPipeObject", [("uuid", "UUID")]),
    ]),
    ("hostId", "UUID"),
    ("source", "string"),
])

HOST, SUBJECT, FILE, EVENT, OPEN = [UUID(int=n) for n in range(1, 6)]
STAMP = 1557945675376853456


def write_records(path, host, rows, source="SOURCE_LINUX_THEIA"):
    with gzip.open(path, "wb") as handle:
        writer(handle, SCHEMA, [{"datum": (f"com.bbn.tc.schema.avro.cdm20.{kind}", datum),
                                 "hostId": host.bytes, "source": source} for kind, datum in rows])


class Cdm20AvroTest(unittest.TestCase):
    def test_two_parts_preserve_raw_identity_and_open_has_no_edge(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            definitions, events = root / "x.bin.1.gz", root / "x.bin.2.gz"
            write_records(definitions, HOST, [
                ("Subject", {"uuid": SUBJECT.bytes, "cid": 90, "startTimestampNanos": STAMP - 10,
                             "properties": {"path": "/bin/test"}}),
                ("FileObject", {"uuid": FILE.bytes, "type": "FILE_OBJECT_FILE",
                                "baseObject": {"properties": {"filename": "/tmp/item"}}}),
            ])
            event_body = {"subject": SUBJECT.bytes, "predicateObject": FILE.bytes, "timestampNanos": STAMP}
            write_records(events, HOST, [
                ("Event", {**event_body, "uuid": EVENT.bytes, "type": "EVENT_WRITE", "size": 5}),
                ("Event", {**event_body, "uuid": OPEN.bytes, "type": "EVENT_OPEN", "size": None}),
            ])
            options = CdmRunOptions("e5-test", str(HOST), str(definitions), "unused", event_log=True,
                                    write_csv=False, subject_uuid_identity=True, out_dir=tmp,
                                    avro_archives=(str(definitions), str(events)))
            graph_path = root / "fixture.tsg"
            limits = GraphLimits()
            graph = GraphStore(TSGGraphWriter(graph_path, scenario="e5-test", database="unused",
                                             event_time_kind="point"), limits)
            table = EventTable.load(ROOT / "data" / "cdm_events.toml")
            report = run_cdm(options, limits, EmitOptions(keep_payload=False), table, graph)
            graph.close()
            self.assertEqual(report["source_host_uuid"], str(HOST).upper())
            self.assertTrue(report["events"]["balanced"])
            with (root / "events.csv").open(encoding="utf-8", newline="") as handle:
                write, open_file = csv.DictReader(handle)
            self.assertEqual((write["member"], write["line_no"], write["uuid"], write["timestamp_ns"]),
                             (events.name, "1", str(EVENT).upper(), str(STAMP)))
            self.assertEqual((open_file["line_no"], open_file["edge_count"]), ("2", "0"))
            with TSGReader(graph_path) as reader:
                edge, = reader.find_edges_by_event_id(1)
                self.assertEqual((edge.action, edge.start_ns, edge.end_ns), ("write", STAMP, STAMP))
                self.assertEqual(reader.find_edges_by_event_id(2), [])

    def test_read_uses_absolute_event_path_for_a_missing_definition(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            archive = root / "fixture.bin.gz"
            pipe = UUID("60000000-0000-0000-0000-000000000001")
            rows = [
                ("Subject", {"uuid": SUBJECT.bytes, "cid": 90, "startTimestampNanos": STAMP - 10,
                             "properties": {"path": "/bin/test"}}),
                ("UnnamedPipeObject", {"uuid": pipe.bytes}),
            ]
            for i, (action, target, path) in enumerate([
                ("EVENT_READ", FILE, "/tmp/item"),
                ("EVENT_READ", FILE, "tmp/item"),
                ("EVENT_READ", FILE, "/tmp/../item"),
                ("EVENT_READ", pipe, "/tmp/item"),
                ("EVENT_READ", None, "/tmp/item"),
                ("EVENT_WRITE", FILE, "/tmp/item"),
            ], start=1):
                rows.append(("Event", {"uuid": UUID(int=100 + i).bytes, "type": action,
                                       "subject": SUBJECT.bytes, "predicateObject": target.bytes if target else None,
                                       "predicateObjectPath": path, "timestampNanos": STAMP + i, "size": 7}))
            write_records(archive, HOST, rows)
            graph_path = root / "fixture.tsg"
            limits = GraphLimits()
            graph = GraphStore(TSGGraphWriter(graph_path, scenario="e5-test", database="unused",
                                             event_time_kind="point"), limits)
            report = run_cdm(CdmRunOptions("e5-test", str(HOST), str(archive), "unused", event_log=True,
                                          write_csv=False, out_dir=tmp, avro_archives=(str(archive),)),
                             limits, EmitOptions(keep_payload=False), EventTable.load(ROOT / "data" / "cdm_events.toml"), graph)
            graph.close()
            self.assertTrue(report["events"]["balanced"])
            with (root / "events.csv").open(encoding="utf-8", newline="") as handle:
                self.assertEqual([r["reason"] for r in csv.DictReader(handle)], [
                    "event_file_path", "unnamed_object:unresolved", "unnamed_object:unresolved",
                    "unnamed_object:pipe", "unnamed_object:none", "unnamed_object:unresolved",
                ])
            with TSGReader(graph_path) as reader:
                self.assertIsNotNone(reader.find_vertex_id("File", "/tmp/item"))
                edge, = reader.find_edges_by_event_id(1)
                self.assertEqual((edge.rel_full, edge.action, edge.src_key, edge.bytes),
                                 ("FileToProcess", "read", "/tmp/item", 7))
                for event_id in range(2, 7):
                    self.assertEqual(reader.find_edges_by_event_id(event_id), [])

    def test_trace_process_id_requires_agreement_with_the_child_definition(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            archive = root / "trace.bin.gz"
            parent, child, inconsistent, other_child = (UUID(int=n).bytes for n in range(21, 25))
            tracer = SUBJECT.bytes

            rows = [("Subject", {"uuid": tracer, "cid": 90, "startTimestampNanos": STAMP - 20})]
            for i, (target, request) in enumerate([
                (parent, "PTRACE_ATTACH"), (parent, "PTRACE_GETREGS"),
                (inconsistent, "PTRACE_ATTACH"), (parent, "umask"),
            ], start=1):
                rows.append(("Event", {"uuid": UUID(int=100 + i).bytes, "type": "EVENT_MODIFY_PROCESS",
                                       "subject": tracer, "predicateObject": target, "timestampNanos": STAMP + i,
                                       "properties": {"request": request}, "threadId": 90}))
            for i, (actor, created, ppid) in enumerate([(parent, child, "91"), (inconsistent, other_child, "192")], start=5):
                rows.extend([
                    ("Subject", {"uuid": created, "cid": 90 + i, "startTimestampNanos": STAMP + i,
                                 "parentSubject": actor, "properties": {"ppid": ppid}}),
                    ("Event", {"uuid": UUID(int=100 + i).bytes, "type": "EVENT_CLONE", "subject": actor,
                               "predicateObject": created, "timestampNanos": STAMP + i, "threadId": 91}),
                ])
            write_records(archive, HOST, rows, "SOURCE_LINUX_SYSCALL_TRACE")
            graph_path = root / "fixture.tsg"
            limits = GraphLimits()
            graph = GraphStore(TSGGraphWriter(graph_path, scenario="e5-test", database="unused",
                                             event_time_kind="point"), limits)
            options = CdmRunOptions("e5-test", str(HOST), str(archive), "unused", event_log=True,
                                    write_csv=False, out_dir=tmp, avro_archives=(str(archive),),
                                    subject_uuid_identity=True, recover_avro_subjects=True)
            table = EventTable.load(ROOT / "data" / "cdm_events.toml")
            report = run_cdm(options, limits, EmitOptions(keep_payload=False), table, graph)
            graph.close()

            restored = str(UUID(bytes=parent)).upper()
            self.assertEqual(set(report["observed_subjects"]), {restored})
            self.assertEqual(report["observed_subjects"][restored]["pid"], 91)
            with TSGReader(graph_path) as reader:
                attach, = reader.find_edges_by_event_id(1)
                query, = reader.find_edges_by_event_id(2)
                clone, = reader.find_edges_by_event_id(5)
                self.assertEqual((attach.action, attach.result), ("ptrace", None))
                self.assertTrue(attach.dst_key.endswith(f"|91|0|{restored}"))
                self.assertEqual(query.src_key, attach.dst_key)
                self.assertEqual(clone.src_key, attach.dst_key)
                for event_id in (3, 4, 6):
                    self.assertEqual(reader.find_edges_by_event_id(event_id), [])

    def test_theia_writes_and_reads_identify_the_same_observed_pipe(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            archive = root / "theia.bin.gz"
            writer_id, reader_id, pipe, unclassified, later_pipe = (UUID(int=i).bytes for i in range(21, 26))
            rows = [("Subject", {"uuid": actor, "cid": pid, "startTimestampNanos": STAMP - 50})
                    for actor, pid in ((writer_id, 91), (reader_id, 92))]
            for n, kind, actor, obj, size, props in (
                (-2, "EVENT_OTHER", writer_id, pipe, None, {"name": "pipe"}),
                (-1, "EVENT_OTHER", writer_id, unclassified, None, {"name": "socketpair"}),
                (20, "EVENT_OTHER", writer_id, later_pipe, None, {"name": "pipe"}),
                (1, "EVENT_WRITE", writer_id, pipe, 12, None),
                (2, "EVENT_READ", reader_id, pipe, 12, None),
                (3, "EVENT_WRITE", writer_id, unclassified, 8, None),
                (4, "EVENT_READ", reader_id, later_pipe, 6, None),
            ):
                if n == 1:
                    rows.extend(("FileObject", {"uuid": obj_id, "type": "FILE_OBJECT_BLOCK", "baseObject": {"properties": {"inode": "0x11"}}})
                                for obj_id in (pipe, unclassified, later_pipe))
                rows.append(("Event", {"uuid": UUID(int=200 + n).bytes, "type": kind, "subject": actor,
                                       "predicateObject": obj, "timestampNanos": STAMP + n, "size": size, "properties": props}))
            write_records(archive, HOST, rows)
            graph_path = root / "fixture.tsg"
            limits = GraphLimits()
            graph = GraphStore(TSGGraphWriter(graph_path, scenario="e5-test", database="unused",
                                             event_time_kind="point"), limits)
            options = CdmRunOptions("e5-test", str(HOST), str(archive), "unused", event_log=True,
                                    write_csv=False, out_dir=tmp, avro_archives=(str(archive),),
                                    time_from_ns=STAMP, subject_uuid_identity=True)
            table = EventTable.load(ROOT / "data" / "cdm_events.toml")
            run_cdm(options, limits, EmitOptions(keep_payload=False), table, graph)
            graph.close()

            key = f"pipe:[{str(UUID(bytes=pipe)).upper()}]"
            with TSGReader(graph_path) as reader:
                outgoing, = reader.find_edges_by_event_id(4)
                incoming, = reader.find_edges_by_event_id(5)
                self.assertEqual((outgoing.dst_key, incoming.src_key), (key, key))
                self.assertEqual((outgoing.bytes, incoming.bytes), (12, 12))
                self.assertEqual((outgoing.result, incoming.result), (None, None))
                self.assertEqual((outgoing.dst_file_type, incoming.src_file_type), ("pipe", "pipe"))
                self.assertEqual(reader.find_edges_by_event_id(6), [])
                self.assertEqual(reader.find_edges_by_event_id(7), [])

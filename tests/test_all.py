"""End-to-end and unit tests for the DTB slot-derivation service.

Run from the repository root:

    python3 -m unittest tests.test_all -v

The suite is stdlib-only (unittest + urllib) and spins the real HTTP
server on an ephemeral loopback port.
"""

from __future__ import annotations

import json
import os
import struct
import sys
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from dtbsvc.api import create_server
from dtbsvc.cli import main as cli_main
from dtbsvc.dtbformat import (
    FDT_BEGIN_NODE,
    FDT_END,
    FDT_END_NODE,
    FDT_PROP,
    Header,
    NSpec,
    Change,
    assemble_blocks,
    be_u32,
    build_dtb,
    build_rsv_block,
    encode_begin_token,
    encode_prop_token,
    prop_string,
    prop_u32,
    read_u32,
    render_derived,
)
from dtbsvc.dtbparse import build_address_map, parse_document
from dtbsvc.engine import Store
from dtbsvc.samples import SAMPLES, get_sample, sample_bytes


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _post_json(url: str, payload: dict, timeout: float = 15):
    data = json.dumps(payload).encode()
    req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, json.loads(r.read().decode())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read().decode())


def _get(url: str, timeout: float = 15):
    req = urllib.request.Request(url, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            body = r.read()
            ct = r.headers.get("Content-Type", "")
            return r.status, (json.loads(body.decode()) if "json" in ct else body), dict(r.headers)
    except urllib.error.HTTPError as e:
        body = e.read()
        ct = e.headers.get("Content-Type", "")
        return e.code, (json.loads(body.decode()) if "json" in ct else body), dict(e.headers)


def _delete(url: str):
    req = urllib.request.Request(url, method="DELETE")
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            return r.status, json.loads(r.read().decode())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read().decode())


def _raw_post(url: str, data: bytes, ctype: str = "application/octet-stream"):
    req = urllib.request.Request(url, data=data, headers={"Content-Type": ctype}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            body = r.read()
            ct = r.headers.get("Content-Type", "")
            return r.status, (json.loads(body.decode()) if "json" in ct else body), dict(r.headers)
    except urllib.error.HTTPError as e:
        body = e.read()
        ct = e.headers.get("Content-Type", "")
        return e.code, (json.loads(body.decode()) if "json" in ct else body), dict(e.headers)


class LiveServer:
    def __init__(self):
        self.store = Store()
        self.httpd = create_server("127.0.0.1", 0, store=self.store)
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()
        self.base = f"http://127.0.0.1:{self.port}/api/v1"

    def stop(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=5)


# ---------------------------------------------------------------------------
# DTB core: samples + validation diagnostics
# ---------------------------------------------------------------------------


class TestBuiltinSamples(unittest.TestCase):
    def test_six_required_categories_present(self):
        ids = {s.id for s in SAMPLES}
        for required in ("valid-v17", "bad-magic", "bad-block-overlap",
                         "bad-token", "bad-string-unterminated", "bad-truncated-tail"):
            self.assertIn(required, ids)
        categories = {s.category for s in SAMPLES}
        for cat in ("valid", "bad_magic", "block_overlap", "token_mismatch",
                    "string_unterminated", "truncated_tail"):
            self.assertIn(cat, categories)

    def test_valid_samples_are_clean(self):
        for sid in ("valid-v17", "valid-minimal"):
            doc = parse_document(sample_bytes(sid))
            self.assertTrue(doc.ok, f"{sid}: {[d.to_dict() for d in doc.errors]}")

    def test_bad_samples_have_offset_reasons_and_expected_codes(self):
        for s in SAMPLES:
            if s.category == "valid":
                continue
            data = s.bytes()
            doc = parse_document(data)
            codes = {d.code for d in doc.errors}
            self.assertFalse(doc.ok, f"{s.id} should be invalid")
            self.assertTrue(any(c in codes for c in s.expected_codes),
                            f"{s.id}: expected one of {s.expected_codes}, got {codes}")
            for d in doc.errors:
                self.assertTrue(d.reason)
                if d.offset is not None:
                    self.assertGreaterEqual(d.offset, 0)
                    self.assertLess(d.offset, len(data) + 1)

    def test_bad_magic_offset_zero(self):
        doc = parse_document(sample_bytes("bad-magic"))
        d = next(d for d in doc.errors if d.code == "bad_magic")
        self.assertEqual(d.offset, 0)
        self.assertEqual(struct.unpack_from(">I", sample_bytes("bad-magic"), 0)[0], 0x12345678)

    def test_bad_token_offset_points_at_token(self):
        data = sample_bytes("bad-token")
        doc = parse_document(data)
        d = next(d for d in doc.errors if d.code == "invalid_token")
        self.assertEqual(read_u32(data, d.offset), 0x00000007)

    def test_unterminated_name_offset_at_string_start(self):
        data = sample_bytes("bad-string-unterminated")
        doc = parse_document(data)
        d = next(d for d in doc.errors if d.code == "string_unterminated")
        needle = b"unterminated-property-name"
        self.assertEqual(data[d.offset:d.offset + len(needle)], needle)


class TestValidatorEdgeCases(unittest.TestCase):
    def test_short_header(self):
        doc = parse_document(b"\xd0\x0d\xfe\xed\x00\x01")
        self.assertFalse(doc.ok)
        self.assertEqual(doc.errors[0].code, "header_truncated")
        self.assertEqual(doc.errors[0].offset, 6)

    def test_duplicate_sibling_names_report_second_begin_offset(self):
        root = NSpec("", children=[NSpec("dup@1"), NSpec("dup@1")])
        data = build_dtb(root)
        doc = parse_document(data)
        d = next(d for d in doc.errors if d.code == "duplicate_node_name")
        self.assertEqual(read_u32(data, d.offset), FDT_BEGIN_NODE)
        self.assertIn("/dup@1", d.details["path"])

    def test_duplicate_property_names(self):
        root = NSpec("", props=[("a", prop_u32([1])), ("a", prop_u32([2]))])
        data = build_dtb(root)
        doc = parse_document(data)
        d = next(d for d in doc.errors if d.code == "duplicate_property_name")
        self.assertEqual(read_u32(data, d.offset), FDT_PROP)

    def test_duplicate_and_invalid_phandle(self):
        root = NSpec("", children=[
            NSpec("n0", props=[("phandle", prop_u32([0x42]))]),
            NSpec("n1", props=[("phandle", prop_u32([0x42]))]),
            NSpec("n2", props=[("phandle", b"\x00\x00")]),
            NSpec("n3", props=[("phandle", prop_u32([0]))]),
        ])
        doc = parse_document(build_dtb(root))
        codes = {d.code for d in doc.errors}
        self.assertIn("duplicate_phandle", codes)
        self.assertIn("invalid_phandle", codes)
        dup = next(d for d in doc.errors if d.code == "duplicate_phandle")
        self.assertEqual(set(dup.details["nodes"]), {"/n0", "/n1"})
        # the duplicate offset is the second phandle value byte offset
        self.assertIn(dup.offset, dup.details["offsets"])

    def test_unmatched_end_node(self):
        struct_block = be_u32(FDT_END_NODE) + be_u32(FDT_END)
        data = assemble_blocks(build_rsv_block(), struct_block, b"")
        doc = parse_document(data)
        self.assertTrue(any(d.code == "token_mismatch" for d in doc.errors))

    def test_block_overlap_detected_with_intersection_offset(self):
        data = sample_bytes("bad-block-overlap")
        doc = parse_document(data)
        ov = next(d for d in doc.errors if d.code == "block_overlap")
        lo, hi = ov.details["overlap"]
        self.assertEqual(ov.offset, lo)
        self.assertLess(lo, hi)


class TestAddressMap(unittest.TestCase):
    def test_two_cell_and_one_cell_decoding_and_enablement(self):
        doc = parse_document(sample_bytes("valid-v17"))
        am = build_address_map(doc)
        by_path = {i.path: i for i in am.intervals}
        mem = by_path["/memory@80000000"]
        self.assertEqual((mem.address, mem.size, mem.end), (0x80000000, 0x40000000, 0xC0000000))
        self.assertEqual((mem.ac, mem.sc), (2, 2))
        uart = by_path["/soc@10000000/uart@10000000"]
        self.assertEqual((uart.address, uart.size, uart.end), (0x10000000, 0x1000, 0x10001000))
        self.assertEqual((uart.ac, uart.sc), (1, 1))
        # status chain
        self.assertIn("/cpus/cpu@0", am.enabled_paths)
        self.assertIn("/cpus/cpu@1", am.disabled_paths)
        self.assertIn("/soc@10000000/spi@10020000", am.disabled_paths)
        self.assertNotIn("/soc@10000000/spi@10020000", by_path)  # disabled -> no interval
        # address-only cpus with #size-cells=<0> produce no interval, no error
        self.assertFalse(any(d.code in ("malformed_reg", "reg_zero_length", "reg_overflow") for d in am.diagnostics))

    def test_default_cells_are_one_one(self):
        root = NSpec("", children=[NSpec("dev@1000", props=[("reg", prop_u32([0x1000, 0x100]))])])
        am = build_address_map(parse_document(build_dtb(root)))
        iv = next(i for i in am.intervals if i.path == "/dev@1000")
        self.assertEqual((iv.ac, iv.sc, iv.end), (1, 1, 0x1100))

    def test_disabled_ancestor_disables_child(self):
        root = NSpec("", children=[
            NSpec("bus@0", props=[("#address-cells", prop_u32([1])), ("#size-cells", prop_u32([1])),
                                 ("status", prop_string("disabled"))],
                  children=[NSpec("dev@10", props=[("reg", prop_u32([0x10, 0x10]))])]),
        ])
        am = build_address_map(parse_document(build_dtb(root)))
        self.assertIn("/bus@0/dev@10", am.disabled_paths)
        self.assertEqual(am.intervals, [])

    def test_zero_length_and_overflow_rejected(self):
        root = NSpec("", props=[("#address-cells", prop_u32([2])), ("#size-cells", prop_u32([2]))],
                     children=[
                         NSpec("zero@1", props=[("reg", prop_u32([0, 0x80000000, 0, 0]))]),
                         NSpec("over@1", props=[("reg", prop_u32([0xFFFFFFFF, 0xFFFFFFFF, 0, 0x10]))]),
                     ])
        am = build_address_map(parse_document(build_dtb(root)))
        codes = {d.code for d in am.diagnostics}
        self.assertIn("reg_zero_length", codes)
        self.assertIn("reg_overflow", codes)

    def test_malformed_reg_length(self):
        root = NSpec("", props=[("#address-cells", prop_u32([1])), ("#size-cells", prop_u32([1]))],
                     children=[NSpec("d", props=[("reg", b"\x00\x00\x10\x00\x00")])])
        am = build_address_map(parse_document(build_dtb(root)))
        self.assertIn("malformed_reg", {d.code for d in am.diagnostics})


class TestExporter(unittest.TestCase):
    def setUp(self):
        self.base = sample_bytes("valid-v17")
        self.doc = parse_document(self.base)

    def test_no_changes_byte_identical(self):
        self.assertEqual(render_derived(self.doc, {}), self.base)

    def test_changed_and_added_props_roundtrip(self):
        changes = {
            ("/soc@10000000/i2c@10030000", "status"): Change(prop_string("disabled"), True),
            ("/", "chassis-policy"): Change(prop_string("dual-slot"), False),
            ("/soc@10000000/uart@10000000", "clock-frequency"): Change(prop_u32([100000000]), False),
        }
        out = render_derived(self.doc, changes)
        doc2 = parse_document(out)
        self.assertTrue(doc2.ok, [d.to_dict() for d in doc2.errors])
        am = build_address_map(doc2)
        self.assertIn("/soc@10000000/i2c@10030000", am.disabled_paths)
        root_props = {p.name: p.value for p in doc2.root.props}
        self.assertEqual(root_props["chassis-policy"], b"dual-slot\x00")
        uart = doc2.node_by_path["/soc@10000000/uart@10000000"]
        cp = next(p for p in uart.props if p.name == "clock-frequency")
        self.assertEqual(read_u32(cp.value, 0), 100000000)
        # rebuild consistency: re-exporting the parsed derived doc with no edits
        self.assertEqual(render_derived(doc2, {}), out)

    def test_unchanged_items_keep_original_bytes_in_order(self):
        changes = {("/", "model"): Change(prop_string("Changed Model"), True)}
        out = render_derived(self.doc, changes)
        # every untouched property token span appears verbatim in the export
        changed = {("/", "model")}
        for n in self.doc.nodes:
            for p in n.props:
                if (n.path, p.name) in changed:
                    continue
                span = self.base[p.token_offset:p.span_end]
                self.assertIn(span, out, f"unchanged prop {n.path}/{p.name} span not preserved")
        # the changed property's original span must NOT be copied verbatim
        model = next(p for p in self.doc.root.props if p.name == "model")
        self.assertNotIn(self.base[model.token_offset:model.span_end], out)
        # original node begin spans preserved in sequence
        for n in self.doc.nodes:
            begin_item = next(it for it in self.doc.stream
                              if it.kind == "begin" and it.node is n)
            self.assertIn(self.base[begin_item.start:begin_item.end], out)

    def test_deletion_tombstone(self):
        changes = {("/aliases", "ethernet0"): Change(None, True)}
        out = render_derived(self.doc, changes)
        doc2 = parse_document(out)
        self.assertTrue(doc2.ok)
        aliases = doc2.node_by_path["/aliases"]
        self.assertNotIn("ethernet0", [p.name for p in aliases.props])
        self.assertIn("serial0", [p.name for p in aliases.props])

    def test_large_property_does_not_break_export_and_preserves_bytes(self):
        big = b"\x5a" * (4 * 1024 * 1024)
        root = NSpec("", props=[("big-blob", big), ("#address-cells", prop_u32([1])),
                                ("#size-cells", prop_u32([1]))],
                     children=[NSpec("m@0", props=[("reg", prop_u32([0, 0x1000]))])])
        data = build_dtb(root)
        doc = parse_document(data)
        self.assertTrue(doc.ok)
        t0 = time.time()
        out = render_derived(doc, {("/", "tiny"): Change(prop_string("ok"), False)})
        elapsed = time.time() - t0
        self.assertLess(elapsed, 20)
        doc2 = parse_document(out)
        self.assertTrue(doc2.ok)
        big2 = next(p for p in doc2.root.props if p.name == "big-blob")
        self.assertEqual(big2.value, big)
        # output grew by only the small added property (~ tens of bytes)
        self.assertLess(len(out) - len(data), 200)


class TestCli(unittest.TestCase):
    def test_check_samples_cli(self):
        rc = cli_main(["check-samples"])
        self.assertEqual(rc, 0)

    def test_validate_cli_on_sample_file(self, tmp_path=None):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "x.dtb"
            p.write_bytes(sample_bytes("bad-magic"))
            rc = cli_main(["validate", str(p)])
            self.assertEqual(rc, 2)
            p2 = Path(d) / "ok.dtb"
            p2.write_bytes(sample_bytes("valid-v17"))
            self.assertEqual(cli_main(["validate", str(p2)]), 0)


# ---------------------------------------------------------------------------
# HTTP API + cross-slot conflict flow
# ---------------------------------------------------------------------------


class TestApiFlow(unittest.TestCase):
    server: LiveServer

    @classmethod
    def setUpClass(cls):
        cls.srv = LiveServer()
        cls.B = cls.srv.base

    @classmethod
    def tearDownClass(cls):
        cls.srv.stop()

    def _create_base(self, sample="valid-v17", name=None):
        st, r = _post_json(f"{self.B}/bases",
                           {"sample_id": sample, **({"name": name} if name else {})})
        self.assertEqual(st, 201, r)
        return r["base"]["id"]

    def _bind(self, bid, sid):
        st, r = _post_json(f"{self.B}/bases/{bid}/slots", {"slot_id": sid})
        self.assertEqual(st, 201, r)

    def _order(self, sid, ops, dry=False):
        path = f"/slots/{sid}/dry-run" if dry else f"/slots/{sid}/orders"
        return _post_json(f"{self.B}{path}", {"operations": ops})

    def test_health_catalog_ui_openapi_and_alias_prefix(self):
        st, r, _ = _get(f"http://127.0.0.1:{self.srv.port}/healthz")
        self.assertEqual(st, 200)
        self.assertEqual(r["status"], "ok")
        st, cat, _ = _get(f"http://127.0.0.1:{self.srv.port}/")
        self.assertEqual(st, 200)
        self.assertIn("endpoints", cat)
        st, ui, hdr = _get(f"http://127.0.0.1:{self.srv.port}/ui")
        self.assertEqual(st, 200)
        self.assertIn("text/html", hdr.get("Content-Type", ""))
        self.assertIn("DTB", ui if isinstance(ui, str) else ui.decode())
        st, spec, _ = _get(f"{self.B}/openapi.json")
        self.assertEqual(st, 200)
        self.assertIn("/bases", spec["paths"])
        # prefix-less alias
        st, r, _ = _get(f"http://127.0.0.1:{self.srv.port}/samples")
        self.assertEqual(st, 200)
        self.assertEqual(len(r["samples"]), len(SAMPLES))
        st, _, _ = _get(f"{self.B}/no-such-route")
        self.assertEqual(st, 404)

    def test_sample_report_endpoints(self):
        for s in SAMPLES:
            st, r, _ = _get(f"{self.B}/samples/{s.id}/report")
            self.assertEqual(st, 200, s.id)
            if s.category == "valid":
                self.assertTrue(r["ok"], s.id)
            else:
                self.assertFalse(r["ok"], s.id)
                self.assertTrue(r["errors"])
                for e in r["errors"]:
                    self.assertIn("reason", e)
        st, data, hdr = _get(f"{self.B}/samples/bad-magic/dtb")
        self.assertEqual(st, 200)
        self.assertIsInstance(data, bytes)
        self.assertEqual(data[:4], struct.pack(">I", 0x12345678))

    def test_stateless_validate_modes(self):
        # JSON sample_id
        st, r = _post_json(f"{self.B}/validate", {"sample_id": "bad-token"})
        self.assertEqual(st, 200)
        self.assertFalse(r["ok"])
        self.assertIn("invalid_token", [e["code"] for e in r["errors"]])
        # raw octet stream
        st, r, _ = _raw_post(f"{self.B}/validate", sample_bytes("valid-v17"))
        self.assertEqual(st, 200)
        self.assertTrue(r["ok"])
        # base64 JSON
        import base64
        st, r = _post_json(f"{self.B}/validate",
                           {"data_b64": base64.b64encode(sample_bytes("bad-string-unterminated")).decode()})
        self.assertFalse(r["ok"])
        self.assertIn("string_unterminated", [e["code"] for e in r["errors"]])

    def test_failed_base_creation_changes_nothing_and_server_keeps_running(self):
        before = _get(f"{self.B}/bases")[1]["bases"]
        st, r = _post_json(f"{self.B}/bases", {"sample_id": "bad-magic"})
        self.assertEqual(st, 422)
        self.assertEqual(r["error"]["code"], "dtb_validation_failed")
        self.assertEqual(r["errors"][0]["code"], "bad_magic")
        after = _get(f"{self.B}/bases")[1]["bases"]
        self.assertEqual(len(before), len(after))
        # process still serves
        self.assertEqual(_get(f"http://127.0.0.1:{self.srv.port}/healthz")[0], 200)

    def test_raw_and_multipart_upload_base(self):
        data = sample_bytes("valid-minimal")
        st, r, _ = _raw_post(f"{self.B}/bases?name=raw-min", data)
        self.assertEqual(st, 201, r)
        bid = r["base"]["id"]
        self.assertEqual(r["base"]["name"], "raw-min")
        # multipart
        boundary = "----unittestboundary"
        body = (
            f"------unittestboundary\r\n"
            f'Content-Disposition: form-data; name="file"; filename="up.dtb"\r\n'
            f"Content-Type: application/octet-stream\r\n\r\n"
        ).encode() + data + b"\r\n------unittestboundary--\r\n"
        st, r, _ = _raw_post(f"{self.B}/bases", body,
                              f"multipart/form-data; boundary=----unittestboundary")
        self.assertEqual(st, 201, r)
        self.assertEqual(r["base"]["source"], "upload")
        self.assertEqual(_delete(f"{self.B}/bases/{bid}")[0], 200)
        self.assertEqual(_delete(f"{self.B}/bases/{r['base']['id']}")[0], 200)

    def test_base_detail_and_pristine_dtb(self):
        bid = self._create_base(name="detail-base")
        st, r, _ = _get(f"{self.B}/bases/{bid}")
        self.assertEqual(st, 200)
        self.assertIn("tree", r["base"])
        self.assertEqual(r["base"]["counts"]["nodes"], 17)
        self.assertTrue(any(n["path"] == "/memory@80000000" for n in r["base"]["tree"]))
        st, data, hdr = _get(f"{self.B}/bases/{bid}/dtb")
        self.assertEqual(st, 200)
        self.assertEqual(data, sample_bytes("valid-v17"))  # pristine bytes
        self.assertEqual(_delete(f"{self.B}/bases/{bid}")[0], 200)

    def test_full_slot_conflict_matrix_and_atomicity(self):
        bid = self._create_base(name="conflict-chassis")
        self._bind(bid, "slot-a")
        self._bind(bid, "slot-b")

        # Happy order on A: status change + property + shared region in free RAM
        ops_a = [
            {"op": "set_status", "node": "/soc@10000000/i2c@10030000", "status": "disabled"},
            {"op": "set_property", "node": "/", "name": "chassis-policy",
             "value": {"type": "string", "value": "dual-slot"}},
            {"op": "put_reservation", "name": "dma-pool", "mode": "shared",
             "start": 0x82000000, "size": 0x01000000},
        ]
        st, r = self._order("slot-a", ops_a)
        self.assertEqual(st, 200, r)
        self.assertEqual(r["slot"]["order_count"], 1)
        self.assertEqual(len(r["slot"]["reservations"]), 1)

        # B joins the same named shared region identically -> accepted
        st, r = self._order("slot-b", [
            {"op": "put_reservation", "name": "dma-pool", "mode": "shared",
             "start": 0x82000000, "size": 0x01000000}])
        self.assertEqual(st, 200, r)

        # Same name, different interval -> whole order rejected
        st, r = self._order("slot-b", [
            {"op": "put_reservation", "name": "dma-pool", "mode": "shared",
             "start": 0x83000000, "size": 0x01000000}])
        self.assertEqual(st, 422)
        self.assertIn("shared_region_inconsistent", [e["code"] for e in r["errors"]])
        st, sb, _ = _get(f"{self.B}/slots/slot-b")
        self.assertEqual(sb["slot"]["order_count"], 1)  # not committed
        self.assertEqual(sb["slot"]["reservations"][0]["start"], 0x82000000)

        # Different name overlapping -> rejected
        st, r = self._order("slot-b", [
            {"op": "put_reservation", "name": "other-pool", "mode": "shared",
             "start": 0x82500000, "size": 0x01000000}])
        self.assertEqual(st, 422)
        codes = [e["code"] for e in r["errors"]]
        self.assertIn("different_named_region_overlap", codes)

        # Exclusive overlapping the shared region -> rejected
        st, r = self._order("slot-b", [
            {"op": "put_reservation", "name": "excl-zone", "mode": "exclusive",
             "start": 0x82800000, "size": 0x100000}])
        self.assertEqual(st, 422)
        self.assertIn("exclusive_region_overlap", [e["code"] for e in r["errors"]])

        # Outside enabled /memory -> rejected (also overlaps a peripheral reg)
        st, r = self._order("slot-b", [
            {"op": "put_reservation", "name": "bad-zone", "mode": "shared",
             "start": 0x10000000, "size": 0x1000}])
        self.assertEqual(st, 422)
        self.assertIn("reservation_outside_memory", [e["code"] for e in r["errors"]])

        # Inside memory but overlapping firmware@80000000 reg -> rejected
        st, r = self._order("slot-b", [
            {"op": "put_reservation", "name": "fw-zone", "mode": "shared",
             "start": 0x80100000, "size": 0x100000}])
        self.assertEqual(st, 422)
        self.assertIn("reservation_overlaps_node_reg", [e["code"] for e in r["errors"]])
        overlap_err = next(e for e in r["errors"] if e["code"] == "reservation_overlaps_node_reg")
        self.assertIn("/firmware@80000000", overlap_err["details"]["node"]["path"])

        # Valid disjoint exclusive in free RAM -> accepted
        st, r = self._order("slot-b", [
            {"op": "put_reservation", "name": "slot1-private", "mode": "exclusive",
             "start": 0x84000000, "size": 0x00200000}])
        self.assertEqual(st, 200, r)

        # A now tries an exclusive at B's region -> cross-slot rejection
        st, r = self._order("slot-a", [
            {"op": "put_reservation", "name": "a-private", "mode": "exclusive",
             "start": 0x84000000, "size": 0x00200000}])
        self.assertEqual(st, 422)
        self.assertIn("exclusive_region_overlap", [e["code"] for e in r["errors"]])

        # Atomic multi-op order: valid property op + conflicting reservation
        st, r = self._order("slot-b", [
            {"op": "set_property", "node": "/", "name": "temp-flag", "value": "x"},
            {"op": "put_reservation", "name": "dma-pool", "mode": "shared",
             "start": 0x90000000, "size": 0x1000},  # same name diff interval vs slot-a
        ])
        self.assertEqual(st, 422)
        st, sb, _ = _get(f"{self.B}/slots/slot-b")
        self.assertFalse(any(c["property"] == "temp-flag" for c in sb["slot"]["changes"]))
        self.assertEqual(sb["slot"]["order_count"], 2)

        # Dry-run of a valid order commits nothing
        before = sb["slot"]["order_count"]
        dry_ops = [{"op": "put_reservation", "name": "dry-zone", "mode": "shared",
                    "start": 0x86000000, "size": 0x100000}]
        st, r = self._order("slot-b", dry_ops, dry=True)
        self.assertEqual(st, 200, r)
        st, sb2, _ = _get(f"{self.B}/slots/slot-b")
        self.assertEqual(sb2["slot"]["order_count"], before)
        self.assertFalse(any(rr["name"] == "dry-zone" for rr in sb2["slot"]["reservations"]))

        # Reservation map is globally consistent
        st, mp, _ = _get(f"{self.B}/bases/{bid}/reservations")
        self.assertEqual(st, 200)
        self.assertEqual(mp["conflicts"], [])
        names = {(x["slot_id"], x["name"]) for x in mp["regions"]}
        self.assertIn(("slot-a", "dma-pool"), names)
        self.assertIn(("slot-b", "slot1-private"), names)

        # Export slot-a derived DTB and verify semantics + validity
        st, data, hdr = _get(f"{self.B}/slots/slot-a/dtb")
        self.assertEqual(st, 200)
        self.assertIn("attachment", hdr.get("Content-Disposition", ""))
        doc = parse_document(data)
        self.assertTrue(doc.ok, [d.to_dict() for d in doc.errors])
        am = build_address_map(doc)
        self.assertIn("/soc@10000000/i2c@10030000", am.disabled_paths)
        pol = next(p for p in doc.root.props if p.name == "chassis-policy")
        self.assertEqual(pol.value, b"dual-slot\x00")

        # In-use base cannot be deleted
        st, r = _delete(f"{self.B}/bases/{bid}")
        self.assertEqual(st, 409)
        self.assertEqual(r["error"]["code"], "base_in_use")
        self.assertEqual(set(r["slot_ids"]), {"slot-a", "slot-b"})

        # Unbind releases; then base deletion succeeds
        self.assertEqual(_delete(f"{self.B}/slots/slot-a")[0], 200)
        self.assertEqual(_delete(f"{self.B}/slots/slot-b")[0], 200)
        self.assertEqual(_delete(f"{self.B}/bases/{bid}")[0], 200)

    def test_order_target_errors(self):
        bid = self._create_base(name="target-errors")
        self._bind(bid, "slot-x")
        st, r = self._order("slot-x", [
            {"op": "set_property", "node": "/no-such-node", "name": "x", "value": 1},
        ])
        self.assertEqual(st, 422)
        self.assertIn("node_not_found", [e["code"] for e in r["errors"]])
        st, r = self._order("slot-x", [{"op": "nope"}])
        self.assertEqual(st, 422)
        self.assertIn("unknown_operation", [e["code"] for e in r["errors"]])
        st, r = self._order("slot-x", [])
        self.assertEqual(st, 422)
        self.assertIn("empty_order", [e["code"] for e in r["errors"]])
        # unknown slot -> 404
        st, r = _post_json(f"{self.B}/slots/ghost/orders", {"operations": []})
        self.assertEqual(st, 404)
        self.assertEqual(_delete(f"{self.B}/slots/slot-x")[0], 200)
        self.assertEqual(_delete(f"{self.B}/bases/{bid}")[0], 200)

    def test_bare_list_order_body_accepted(self):
        bid = self._create_base(name="bare-list")
        self._bind(bid, "slot-bare")
        body = json.dumps([
            {"op": "set_status", "node": "/chosen", "status": "okay"},
            {"op": "put_reservation", "name": "bare-region", "mode": "shared",
             "start": 0x8A000000, "size": 0x100000},
        ]).encode()
        st, r, _ = _raw_post(f"{self.B}/slots/slot-bare/orders", body, "application/json")
        self.assertEqual(st, 200, r)
        self.assertEqual(len(r["slot"]["reservations"]), 1)
        self.assertEqual(_delete(f"{self.B}/slots/slot-bare")[0], 200)
        self.assertEqual(_delete(f"{self.B}/bases/{bid}")[0], 200)

    def test_same_name_shared_consistency_across_three_slots(self):
        bid = self._create_base(name="three-slots")
        for sid in ("s1", "s2", "s3"):
            self._bind(bid, sid)
        region = {"op": "put_reservation", "name": "shared-buf", "mode": "shared",
                  "start": 0x88000000, "size": 0x00100000}
        for sid in ("s1", "s2", "s3"):
            st, r = self._order(sid, [dict(region)])
            self.assertEqual(st, 200, (sid, r))
        # fourth slot with identical region also fine
        self._bind(bid, "s4")
        st, r = self._order("s4", [dict(region)])
        self.assertEqual(st, 200, r)
        st, mp, _ = _get(f"{self.B}/bases/{bid}/reservations")
        self.assertEqual(mp["conflicts"], [])
        for sid in ("s1", "s2", "s3", "s4"):
            self.assertEqual(_delete(f"{self.B}/slots/{sid}")[0], 200)
        self.assertEqual(_delete(f"{self.B}/bases/{bid}")[0], 200)


if __name__ == "__main__":
    unittest.main(verbosity=2)

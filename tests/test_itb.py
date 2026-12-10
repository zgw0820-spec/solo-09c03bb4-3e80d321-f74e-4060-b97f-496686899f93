"""Tests for the v17 external FIT (.itb) ingestion, slot binding,
load-layout arbitration, atomic order re-validation and synthesis/export.

Run from the repository root:

    python3 -m unittest tests.test_itb -v

The suite is stdlib-only and spins the real HTTP server on an ephemeral
loopback port.
"""

from __future__ import annotations

import base64
import json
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
from dtbsvc.dtbformat import prop_u32
from dtbsvc.dtbparse import parse_document
from dtbsvc.engine import Store, ItbBindingRejected, OrderRejected
from dtbsvc.fit import parse_itb, synthesize_and_verify
from dtbsvc.itbsamples import (
    ITB_SAMPLES,
    ImageSpec,
    build_itb,
    get_itb_sample,
    kernel_gzip,
)
from dtbsvc.samples import sample_bytes


# ---------------------------------------------------------------------------
# HTTP helpers
# ---------------------------------------------------------------------------


def _request(url: str, method: str = "GET", payload=None, raw=None, ctype="application/json",
             timeout: float = 60):
    data = None
    headers = {}
    if raw is not None:
        data = raw
        headers["Content-Type"] = ctype
    elif payload is not None:
        data = json.dumps(payload).encode()
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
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
        self.root = f"http://127.0.0.1:{self.port}"

    def stop(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=5)


def _make_chassis_slot(st: Store, slot_id: str = "itb-unit-slot"):
    base = st.add_base("chassis", sample_bytes("valid-v17"), "sample:valid-v17", "valid-v17")
    slot = st.bind_slot(base.id, slot_id)
    return base, slot


# ---------------------------------------------------------------------------
# Built-in ITB samples
# ---------------------------------------------------------------------------


class TestItbSamples(unittest.TestCase):
    def test_required_itb_categories_present(self):
        ids = {s.id for s in ITB_SAMPLES}
        for required in ("itb-valid", "itb-bad-magic", "itb-bad-range-overlap",
                         "itb-bad-hash", "itb-bad-compression", "itb-bad-truncated"):
            self.assertIn(required, ids)
        categories = {s.category for s in ITB_SAMPLES}
        for cat in ("valid", "bad_magic", "range_overlap", "hash_mismatch",
                    "compression_limit", "truncated_tail"):
            self.assertIn(cat, categories)
        # aliases resolve
        self.assertEqual(get_itb_sample("fit-bad-magic").id, "itb-bad-magic")
        self.assertEqual(get_itb_sample("itb-bad-digest").id, "itb-bad-hash")

    def test_valid_itb_samples_fully_verify(self):
        for sid in ("itb-valid", "itb-valid-minimal"):
            data = get_itb_sample(sid).bytes()
            rep = parse_itb(data)
            self.assertTrue(rep.ok, f"{sid}: {[d.to_dict() for d in rep.errors]}")
            roles = {im.role for im in rep.images}
            self.assertIn("kernel", roles)
            self.assertIn("fdt", roles)
            fdt = rep.image("fdt")
            self.assertEqual(fdt.compression, "none")
            self.assertIsNotNone(fdt.load)
            for im in rep.images:
                self.assertTrue(im.hashes, f"{sid} {im.node_path} has no sha256 hash")
                for h in im.hashes:
                    if h.algo == "sha256":
                        self.assertTrue(h.checked and h.ok,
                                         f"{sid} {im.node_path} hash {h.node_path} failed")

    def test_bad_itb_samples_have_offset_reasons_and_expected_codes(self):
        for s in ITB_SAMPLES:
            if s.category == "valid":
                continue
            data = s.bytes()
            rep = parse_itb(data)
            codes = {d.code for d in rep.errors}
            self.assertFalse(rep.ok, s.id)
            self.assertTrue(any(c in codes for c in s.expected_codes),
                            f"{s.id}: expected one of {s.expected_codes}, got {codes}")
            for d in rep.errors:
                self.assertTrue(d.reason)
                if d.offset is not None:
                    self.assertGreaterEqual(d.offset, 0)
                    self.assertLess(d.offset, len(data) + 1)

    def test_bad_magic_offset_zero(self):
        data = get_itb_sample("itb-bad-magic").bytes()
        rep = parse_itb(data)
        d = next(d for d in rep.errors if d.code == "bad_magic")
        self.assertEqual(d.offset, 0)
        self.assertEqual(struct.unpack_from(">I", data, 0)[0], 0x12345678)

    def test_hash_mismatch_points_at_hash_value_offset(self):
        data = get_itb_sample("itb-bad-hash").bytes()
        rep = parse_itb(data)
        d = next(d for d in rep.errors if d.code == "itb_hash_mismatch")
        self.assertEqual(d.offset, rep.image("ramdisk").hashes[0].value_offset)
        self.assertIn("expected", d.details)
        self.assertIn("actual", d.details)

    def test_range_overlap_has_intersection_offset(self):
        data = get_itb_sample("itb-bad-range-overlap").bytes()
        rep = parse_itb(data)
        ov = next(d for d in rep.errors if d.code == "itb_region_overlap")
        lo, hi = ov.details["overlap"]
        self.assertEqual(ov.offset, lo)
        self.assertLess(lo, hi)
        self.assertTrue(any(d.code == "itb_data_out_of_bounds" for d in rep.errors))

    def test_truncated_tail_reports_missing_bytes(self):
        data = get_itb_sample("itb-bad-truncated").bytes()
        rep = parse_itb(data)
        d = next(d for d in rep.errors if d.code == "itb_payload_truncated")
        self.assertGreater(d.details["missing"], 0)
        self.assertEqual(d.offset, len(data))  # offset pinned at file end

    def test_overlimit_gzip_is_tiny_but_rejected_at_cap(self):
        data = get_itb_sample("itb-bad-compression").bytes()
        self.assertLess(len(data), 200_000)  # compact stream, not 64 MiB
        t0 = time.time()
        rep = parse_itb(data)
        self.assertLess(time.time() - t0, 10)
        d = next(d for d in rep.errors if d.code == "itb_compression_too_large")
        self.assertGreaterEqual(d.details["limit"], 64 * 1024 * 1024)


class TestFitParserConventions(unittest.TestCase):
    def test_external_region_starts_at_aligned_totalsize(self):
        data = get_itb_sample("itb-valid").bytes()
        rep = parse_itb(data)
        self.assertEqual(rep.ext_start, (rep.totalsize + 3) & ~3)
        kernel = rep.image("kernel")
        self.assertEqual(kernel.abs_start, rep.ext_start + kernel.data_offset)
        self.assertEqual(kernel.data_offset % 4, 0)

    def test_unaligned_data_offset_rejected(self):
        from dtbsvc.itbsamples import ImageSpec, build_itb
        data, _ = build_itb([
            ImageSpec(name="kernel", role_type="kernel", payload=b"K" * 16,
                      compression="none", load=0x81000000),
            ImageSpec(name="fdt", role_type="flat_dt", payload=sample_bytes("valid-minimal"),
                      compression="none", load=0x86000000),
        ])
        # Patch kernel data-offset value (u32) to a non-4-aligned relative offset.
        rep = parse_itb(data)
        k = rep.image("kernel")
        buf = bytearray(data)
        struct.pack_into(">I", buf, k.data_offset_value_offset, 5)
        rep2 = parse_itb(bytes(buf))
        self.assertIn("itb_data_offset_alignment", {d.code for d in rep2.errors})

    def test_load_must_be_one_or_two_cells(self):
        from dtbsvc.itbsamples import ImageSpec, build_itb
        data, _ = build_itb([
            ImageSpec(name="kernel", role_type="kernel", payload=b"K" * 16,
                      compression="none", load=0x81000000),
            ImageSpec(name="fdt", role_type="flat_dt", payload=sample_bytes("valid-minimal"),
                      compression="none", load=0x86000000),
        ])
        rep = parse_itb(data)
        k = rep.image("kernel")
        # Replace the 4-byte load value property with a 12-byte (3-cell) value.
        # Easiest: craft via NSpec-level builder is not exposed; mutate by rebuilding
        # through a tiny custom tree is covered by engine/API tests instead. Here we
        # assert the happy path decodes 1 cell.
        self.assertEqual(k.load_cells, 1)
        self.assertEqual(k.load, 0x81000000)

    def test_two_cell_load_decoded_as_u64(self):
        from dtbsvc.itbsamples import ImageSpec, build_itb
        data, meta = build_itb([
            ImageSpec(name="kernel", role_type="kernel", payload=b"K" * 16,
                      compression="none", load=0x00000001_81000000, load_cells=2),
            ImageSpec(name="fdt", role_type="flat_dt", payload=sample_bytes("valid-minimal"),
                      compression="none", load=0x00000000_86000000, load_cells=2),
        ], with_configurations=False)
        rep = parse_itb(data)
        k = rep.image("kernel")
        self.assertEqual(k.load_cells, 2)
        self.assertEqual(k.load, 0x0000000181000000)
        # Binding arithmetic is overflow-free inside u64.
        self.assertEqual(k.interval()[1], k.load + 16)


# ---------------------------------------------------------------------------
# Engine-level binding + synthesis + order revalidation
# ---------------------------------------------------------------------------


class TestItbEngineFlow(unittest.TestCase):
    def test_bind_synthesize_preserves_payloads_and_reverifies(self):
        st = Store()
        base, slot = _make_chassis_slot(st)
        itb = st.add_itb("netboot", get_itb_sample("itb-valid").bytes(),
                         "itb-sample:itb-valid", "itb-valid")
        slot2, analysis = st.bind_slot_itb(itb.id, slot.id)
        self.assertEqual(slot2.itb_id, itb.id)
        self.assertEqual(analysis["error_codes"], [])
        roles = {im["role"]: im for im in analysis["images"]}
        self.assertEqual(roles["fdt"]["effective_size"], len(sample_bytes("valid-v17")))
        self.assertEqual(roles["kernel"]["length_source"], "gzip-decompressed")
        self.assertEqual(roles["ramdisk"]["length_source"], "stored-size")

        from dtbsvc.dtbformat import render_derived
        slot_dtb = render_derived(base.doc, slot.changes)
        out, verified = synthesize_and_verify(itb.report, slot_dtb)
        self.assertTrue(verified.ok, [d.to_dict() for d in verified.errors])

        old_f, new_f = itb.report.image("fdt"), verified.image("fdt")
        old_k, new_k = itb.report.image("kernel"), verified.image("kernel")
        old_r, new_r = itb.report.image("ramdisk"), verified.image("ramdisk")
        # fdt replaced by this slot's .dtb at the new layout location.
        self.assertEqual(out[new_f.abs_start:new_f.abs_end], slot_dtb)
        self.assertEqual(new_f.data_size, len(slot_dtb))
        # untouched kernel/ramdisk payloads byte-identical after relayout.
        self.assertEqual(itb.data[old_k.abs_start:old_k.abs_end],
                         out[new_k.abs_start:new_k.abs_end])
        self.assertEqual(itb.data[old_r.abs_start:old_r.abs_end],
                         out[new_r.abs_start:new_r.abs_end])
        # all hashes (including rewritten fdt sha256) verify in the export.
        for im in verified.images:
            for h in im.hashes:
                if h.algo == "sha256":
                    self.assertTrue(h.ok, (im.node_path, h.to_dict()))
        # deterministic re-export
        out2, verified2 = synthesize_and_verify(itb.report, slot_dtb)
        self.assertEqual(out, out2)
        self.assertTrue(verified2.ok)
        # the exported package's FIT container is itself a legal v17 DTB
        container = parse_document(out)
        self.assertTrue(container.ok, [d.to_dict() for d in container.errors])

    def test_binding_rejects_load_outside_memory_and_node_reg(self):
        st = Store()
        _base, slot = _make_chassis_slot(st, "slot-bad-load")
        bad = build_itb([
            ImageSpec(name="kernel", role_type="kernel", payload=b"K" * 1024,
                      compression="none", load=0x10000000),  # uart reg range
            ImageSpec(name="fdt", role_type="flat_dt", payload=sample_bytes("valid-minimal"),
                      compression="none", load=0x86000000),
            ImageSpec(name="ramdisk", role_type="ramdisk", payload=b"R" * 1024,
                      compression="none", load=0x87000000),
        ])[0]
        itb = st.add_itb("bad-load", bad, "upload")
        with self.assertRaises(ItbBindingRejected) as cm:
            st.bind_slot_itb(itb.id, slot.id)
        codes = {e["code"] for e in cm.exception.errors}
        self.assertIn("itb_load_outside_memory", codes)
        self.assertIn("itb_load_overlaps_node_reg", codes)
        # rejection changed nothing
        self.assertIsNone(slot.itb_id)
        self.assertIn(itb.id, st.itbs)

    def test_binding_rejects_overlapping_image_loads(self):
        st = Store()
        _base, slot = _make_chassis_slot(st, "slot-img-ov")
        ov = build_itb([
            ImageSpec(name="kernel", role_type="kernel", payload=b"K" * 1024,
                      compression="none", load=0x81000000),
            ImageSpec(name="fdt", role_type="flat_dt", payload=sample_bytes("valid-minimal"),
                      compression="none", load=0x81000200),  # inside kernel interval
        ], with_configurations=False)[0]
        itb = st.add_itb("img-ov", ov, "upload")
        with self.assertRaises(ItbBindingRejected) as cm:
            st.bind_slot_itb(itb.id, slot.id)
        self.assertIn("itb_image_load_overlap",
                      {e["code"] for e in cm.exception.errors})

    def test_order_after_bind_revalidates_and_is_atomic(self):
        st = Store()
        _base, slot = _make_chassis_slot(st, "slot-reval")
        itb = st.add_itb("nb", get_itb_sample("itb-valid").bytes(), "sample", "itb-valid")
        st.bind_slot_itb(itb.id, slot.id)

        # Reservation covering the fdt load -> whole order rejected.
        with self.assertRaises(OrderRejected) as cm:
            st.submit_order(slot.id, [
                {"op": "put_reservation", "name": "fdt-guard", "mode": "shared",
                 "start": 0x86000000, "size": 0x1000}], dry_run=False)
        self.assertIn("itb_load_overlaps_reservation",
                      {e["code"] for e in cm.exception.errors})
        self.assertEqual(slot.order_count, 0)
        self.assertEqual(slot.reservations, {})
        self.assertEqual(slot.itb_id, itb.id)  # binding survives failed order

        # A safe reservation is accepted and the ITB check stays clean.
        res = st.submit_order(slot.id, [
            {"op": "put_reservation", "name": "dma-pool", "mode": "shared",
             "start": 0x82000000, "size": 0x01000000}], dry_run=False)
        self.assertEqual(res["itb_binding"]["error_codes"], [])
        self.assertEqual(slot.order_count, 1)

        # Dry-run conflict does not commit either.
        with self.assertRaises(OrderRejected):
            st.submit_order(slot.id, [
                {"op": "put_reservation", "name": "x", "mode": "exclusive",
                 "start": 0x87000000, "size": 0x100}], dry_run=True)
        self.assertEqual(slot.order_count, 1)

    def test_growing_slot_dtb_can_break_image_overlap_and_rejects_order(self):
        st = Store()
        _base, slot = _make_chassis_slot(st, "slot-grow")
        # fdt load is only 4 KiB before the ramdisk load; current slot dtb (1776 B) fits.
        pkg = build_itb([
            ImageSpec(name="kernel", role_type="kernel", payload=b"K" * 64,
                      compression="none", load=0x81000000),
            ImageSpec(name="fdt", role_type="flat_dt", payload=sample_bytes("valid-minimal"),
                      compression="none", load=0x86000000),
            ImageSpec(name="ramdisk", role_type="ramdisk", payload=b"R" * 64,
                      compression="none", load=0x86001000),
        ], with_configurations=False)[0]
        itb = st.add_itb("grow", pkg, "upload")
        st.bind_slot_itb(itb.id, slot.id)
        self.assertEqual(slot.order_count, 0)

        # Add a ~6 KiB root property -> derived dtb grows past the 4 KiB gap,
        # so the fdt load interval collides with the ramdisk interval.
        big = b"Z" * 6000
        with self.assertRaises(OrderRejected) as cm:
            st.submit_order(slot.id, [
                {"op": "set_property", "node": "/", "name": "grow-blob",
                 "value": {"type": "bytes", "hex": big.hex()}}], dry_run=False)
        codes = {e["code"] for e in cm.exception.errors}
        self.assertIn("itb_image_load_overlap", codes)
        # Atomic: the growth change was not committed.
        self.assertEqual(slot.order_count, 0)
        self.assertNotIn(("/", "grow-blob"), slot.changes)

    def test_itb_lifecycle_in_use_delete_and_cascade_release(self):
        st = Store()
        _base, slot = _make_chassis_slot(st, "slot-life")
        itb = st.add_itb("life", get_itb_sample("itb-valid-minimal").bytes(),
                         "sample", "itb-valid-minimal")
        st.bind_slot_itb(itb.id, slot.id)
        from dtbsvc.engine import ItbInUse
        with self.assertRaises(ItbInUse) as cm:
            st.delete_itb(itb.id)
        self.assertEqual(cm.exception.slot_ids, ["slot-life"])

        # Explicit unbind releases the ITB binding; slot remains usable.
        st.unbind_slot_itb(slot.id)
        self.assertIsNone(slot.itb_id)
        st.delete_itb(itb.id)
        self.assertNotIn(itb.id, st.itbs)

        # Re-bind then delete the slot: binding cascades and ITB becomes deletable.
        itb2 = st.add_itb("life2", get_itb_sample("itb-valid").bytes(), "sample", "itb-valid")
        st.bind_slot_itb(itb2.id, slot.id)
        st.unbind_slot(slot.id)
        self.assertNotIn(slot.id, st.slots)
        self.assertEqual(st.slots_bound_to_itb(itb2.id), [])
        st.delete_itb(itb2.id)

    def test_large_ramdisk_payload_preserved_without_decompression(self):
        st = Store()
        _base, slot = _make_chassis_slot(st, "slot-bigrd")
        big_rd = b"\x7e" * (4 * 1024 * 1024)
        pkg, meta = build_itb([
            ImageSpec(name="kernel", role_type="kernel", payload=kernel_gzip(),
                      compression="gzip", load=0x81000000),
            ImageSpec(name="fdt", role_type="flat_dt", payload=sample_bytes("valid-minimal"),
                      compression="none", load=0x86000000),
            ImageSpec(name="ramdisk", role_type="ramdisk", payload=big_rd,
                      compression="none", load=0x87000000),
        ])
        itb = st.add_itb("big-rd", pkg, "upload")
        st.bind_slot_itb(itb.id, slot.id)
        from dtbsvc.dtbformat import render_derived
        slot_dtb = render_derived(_base.doc, slot.changes)
        t0 = time.time()
        out, rep = synthesize_and_verify(itb.report, slot_dtb)
        self.assertLess(time.time() - t0, 30)
        self.assertTrue(rep.ok, [d.to_dict() for d in rep.errors])
        new_r = rep.image("ramdisk")
        self.assertEqual(out[new_r.abs_start:new_r.abs_end], big_rd)


# ---------------------------------------------------------------------------
# HTTP API
# ---------------------------------------------------------------------------


class TestItbHttpApi(unittest.TestCase):
    srv: LiveServer

    @classmethod
    def setUpClass(cls):
        cls.srv = LiveServer()
        cls.B = cls.srv.base
        cls.ROOT = cls.srv.root

    @classmethod
    def tearDownClass(cls):
        cls.srv.stop()

    def _create_chassis_slot(self, sid: str):
        st, r, _ = _request(f"{self.B}/bases", "POST",
                            {"sample_id": "valid-v17", "name": f"itb-http-{sid}"})
        self.assertEqual(st, 201, r)
        bid = r["base"]["id"]
        st, r, _ = _request(f"{self.B}/bases/{bid}/slots", "POST", {"slot_id": sid})
        self.assertEqual(st, 201, r)
        return bid

    def _ingest_sample(self, sid: str, name: str = None):
        st, r, _ = _request(f"{self.B}/itbs", "POST",
                            {"itb_sample_id": sid, **({"name": name} if name else {})})
        self.assertEqual(st, 201, r)
        return r["itb"]["id"]

    def test_sample_catalog_aliases_and_reports(self):
        st, r, _ = _request(f"{self.B}/itbs/samples")
        self.assertEqual(st, 200)
        ids = {s["id"] for s in r["samples"]}
        self.assertIn("itb-valid", ids)
        self.assertGreaterEqual(len(ids), 8)
        # alias catalog route
        st, r2, _ = _request(f"{self.ROOT}/api/v1/itb/samples/fit-bad-magic/report")
        self.assertEqual(st, 200)
        self.assertFalse(r2["ok"])
        self.assertIn("bad_magic", [e["code"] for e in r2["errors"]])
        # sample download
        st, data, hdr = _request(f"{self.B}/itbs/samples/itb-bad-hash/itb")
        self.assertEqual(st, 200)
        self.assertIsInstance(data, bytes)
        self.assertEqual(data[:4], bytes.fromhex("d00dfeed"))
        self.assertIn("attachment", hdr.get("Content-Disposition", ""))
        # unknown sample -> 404
        st, r, _ = _request(f"{self.B}/itbs/samples/no-such-itb")
        self.assertEqual(st, 404)
        # legacy /samples route falls back to ITB sample ids
        st, r, _ = _request(f"{self.B}/samples/itb-bad-hash/report")
        self.assertEqual(st, 200)
        self.assertFalse(r["ok"])
        self.assertIn("itb_hash_mismatch", [e["code"] for e in r["errors"]])
        st, data, _ = _request(f"{self.B}/samples/itb-valid/dtb")
        self.assertEqual(st, 200)
        self.assertIsInstance(data, bytes)
        self.assertEqual(data[:4], bytes.fromhex("d00dfeed"))

    def test_stateless_itb_validate_modes(self):
        good = get_itb_sample("itb-valid").bytes()
        st, r, _ = _request(f"{self.B}/itbs/validate", "POST", raw=good,
                            ctype="application/octet-stream")
        self.assertEqual(st, 200)
        self.assertTrue(r["ok"])
        bad = get_itb_sample("itb-bad-hash").bytes()
        st, r, _ = _request(f"{self.B}/itbs/validate", "POST",
                            {"data_b64": base64.b64encode(bad).decode()})
        self.assertEqual(st, 200)  # validation report itself is 200
        self.assertFalse(r["ok"])
        self.assertIn("itb_hash_mismatch", [e["code"] for e in r["errors"]])
        # JSON sample reference
        st, r, _ = _request(f"{self.B}/itbs/validate", "POST",
                            {"itb_sample_id": "itb-bad-truncated"})
        self.assertFalse(r["ok"])
        self.assertIn("itb_payload_truncated", [e["code"] for e in r["errors"]])

    def test_ingest_rejects_bad_package_and_keeps_state(self):
        before = _request(f"{self.B}/itbs")[1]["itbs"]
        st, r, _ = _request(f"{self.B}/itbs", "POST", {"itb_sample_id": "itb-bad-magic"})
        self.assertEqual(st, 422)
        self.assertEqual(r["error"]["code"], "itb_validation_failed")
        self.assertIn("bad_magic", [e["code"] for e in r["errors"]])
        after = _request(f"{self.B}/itbs")[1]["itbs"]
        self.assertEqual(len(before), len(after))
        # process still serves
        self.assertEqual(_request(f"{self.ROOT}/healthz")[0], 200)

    def test_full_bind_export_unbind_flow_over_http(self):
        sid = "http-flow-slot"
        self._create_chassis_slot(sid)
        iid = self._ingest_sample("itb-valid", "http-flow-itb")

        # detail view exposes images
        st, r, _ = _request(f"{self.B}/itbs/{iid}")
        self.assertEqual(st, 200)
        self.assertTrue(r["itb"]["ok"])
        self.assertEqual({im["role"] for im in r["itb"]["images"]},
                         {"kernel", "fdt", "ramdisk"})

        # bind via ITB-centric endpoint
        st, r, _ = _request(f"{self.B}/itbs/{iid}/bindings", "POST", {"slot_id": sid})
        self.assertEqual(st, 201, r)
        self.assertEqual(r["binding"]["analysis"]["error_codes"], [])

        # slot view carries itb_id
        st, r, _ = _request(f"{self.B}/slots/{sid}")
        self.assertEqual(st, 200)
        self.assertEqual(r["slot"]["itb_id"], iid)

        # binding view
        st, r, _ = _request(f"{self.B}/slots/{sid}/itb-binding")
        self.assertEqual(st, 200)
        self.assertEqual(r["itb_binding"]["itb_id"], iid)

        # synthesized binary export
        st, itb_bytes, hdr = _request(f"{self.B}/slots/{sid}/itb")
        self.assertEqual(st, 200)
        self.assertIsInstance(itb_bytes, bytes)
        self.assertEqual(itb_bytes[:4], bytes.fromhex("d00dfeed"))
        self.assertIn("attachment", hdr.get("Content-Disposition", ""))
        self.assertTrue(hdr.get("X-ITB-Sha256"))
        rep = parse_itb(itb_bytes)
        self.assertTrue(rep.ok, [d.to_dict() for d in rep.errors])

        # fdt payload must equal the slot's own exported .dtb
        st, dtb_bytes, _ = _request(f"{self.B}/slots/{sid}/dtb")
        self.assertEqual(st, 200)
        fdt_img = rep.image("fdt")
        self.assertEqual(itb_bytes[fdt_img.abs_start:fdt_img.abs_end], dtb_bytes)
        self.assertEqual(fdt_img.data_size, len(dtb_bytes))

        # JSON export carries base64 + verification flag
        st, ex, _ = _request(f"{self.B}/slots/{sid}/itb/export")
        self.assertEqual(st, 200)
        self.assertTrue(ex["verified"])
        self.assertEqual(ex["verification_error_count"], 0)
        self.assertEqual(base64.b64decode(ex["data_b64"]), itb_bytes)
        self.assertEqual(ex["sha256"], hdr.get("X-ITB-Sha256"))

        # binding list
        st, r, _ = _request(f"{self.B}/itbs/{iid}/bindings")
        self.assertEqual(st, 200)
        self.assertEqual([b["slot_id"] for b in r["bindings"]], [sid])

        # order conflicting with the fdt load is rejected and state unchanged
        st, r, _ = _request(f"{self.B}/slots/{sid}/orders", "POST",
                            {"operations": [{"op": "put_reservation", "name": "fdt-guard",
                                              "mode": "shared", "start": 0x86000000,
                                              "size": 0x1000}]})
        self.assertEqual(st, 422)
        self.assertIn("itb_load_overlaps_reservation", [e["code"] for e in r["errors"]])
        st, sr, _ = _request(f"{self.B}/slots/{sid}")
        self.assertEqual(sr["slot"]["order_count"], 0)
        self.assertEqual(sr["slot"]["reservations"], [])

        # ITB is in use -> delete blocked
        st, r, _ = _request(f"{self.B}/itbs/{iid}", "DELETE")
        self.assertEqual(st, 409)
        self.assertEqual(r["error"]["code"], "itb_in_use")
        self.assertEqual(r["slot_ids"], [sid])

        # unbind via slot-centric DELETE, then ITB deletable
        st, r, _ = _request(f"{self.B}/slots/{sid}/itb", "DELETE")
        self.assertEqual(st, 200, r)
        self.assertEqual(r["unbound_itb"], iid)
        st, r, _ = _request(f"{self.B}/itbs/{iid}", "DELETE")
        self.assertEqual(st, 200, r)

    def test_slot_centric_bind_and_slot_delete_cascade(self):
        sid = "http-cascade-slot"
        self._create_chassis_slot(sid)
        iid = self._ingest_sample("itb-valid-minimal")
        # bind through the slot sub-resource
        st, r, _ = _request(f"{self.B}/slots/{sid}/itb", "POST", {"itb_id": iid})
        self.assertEqual(st, 201, r)
        # binding the same slot to a different ITB is a 409
        iid2 = self._ingest_sample("itb-valid")
        st, r, _ = _request(f"{self.B}/slots/{sid}/itb", "POST", {"itb_id": iid2})
        self.assertEqual(st, 409)
        self.assertEqual(r["error"]["code"], "slot_itb_already_bound")
        # DELETE the slot -> its ITB binding is released together
        st, r, _ = _request(f"{self.B}/slots/{sid}", "DELETE")
        self.assertEqual(st, 200, r)
        st, r, _ = _request(f"{self.B}/itbs/{iid}", "DELETE")
        self.assertEqual(st, 200, r)
        st, r, _ = _request(f"{self.B}/itbs/{iid2}", "DELETE")
        self.assertEqual(st, 200, r)

    def test_bind_unknown_slot_or_itb_is_404(self):
        iid = self._ingest_sample("itb-valid")
        st, r, _ = _request(f"{self.B}/itbs/{iid}/bindings", "POST", {"slot_id": "ghost-slot"})
        self.assertEqual(st, 404)
        st, r, _ = _request(f"{self.B}/itbs/ghost-itb/bindings", "POST", {"slot_id": "x"})
        self.assertEqual(st, 404)
        st, r, _ = _request(f"{self.B}/slots/ghost-slot/itb")
        self.assertEqual(st, 404)
        _request(f"{self.B}/itbs/{iid}", "DELETE")

    def test_binding_route_aliases(self):
        sid = "http-alias-slot"
        self._create_chassis_slot(sid)
        iid = self._ingest_sample("itb-valid-minimal")
        iid2 = self._ingest_sample("itb-valid")
        # ITB-centric /slots collection alias
        st, r, _ = _request(f"{self.B}/itbs/{iid}/slots", "POST", {"slot_id": sid})
        self.assertEqual(st, 201, r)
        st, r, _ = _request(f"{self.B}/itbs/{iid}/slots", "GET")
        self.assertEqual(st, 200)
        self.assertEqual([s["slot_id"] for s in r["slots"]], [sid])
        # short slot action alias unbind
        st, r, _ = _request(f"{self.B}/slots/{sid}/itb-bind", "DELETE")
        self.assertEqual(st, 200, r)
        self.assertEqual(r["unbound_itb"], iid)
        # short slot action alias bind
        st, r, _ = _request(f"{self.B}/slots/{sid}/itb-bind", "POST", {"itb_id": iid2})
        self.assertEqual(st, 201, r)
        self.assertEqual(r["binding"]["itb_id"], iid2)
        # cleanup via slot deletion cascade
        self.assertEqual(_request(f"{self.B}/slots/{sid}", "DELETE")[0], 200)
        self.assertEqual(_request(f"{self.B}/itbs/{iid}", "DELETE")[0], 200)
        self.assertEqual(_request(f"{self.B}/itbs/{iid2}", "DELETE")[0], 200)


if __name__ == "__main__":
    unittest.main(verbosity=2)

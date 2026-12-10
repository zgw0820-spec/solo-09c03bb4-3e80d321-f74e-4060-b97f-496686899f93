"""HTTP API for the DTB verification & slot-derivation service.

The router exposes the canonical ``/api/v1/...`` surface and the same
routes without the prefix (e.g. ``/bases``) for convenience.  All responses
are JSON except ``.../dtb`` downloads and the bundled web console.
"""

from __future__ import annotations

import json
import re
import traceback
from http import HTTPStatus
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.parse import parse_qs, urlparse

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import SERVICE_NAME, __version__
from .dtbformat import describe_value
from .dtbparse import parse_document
from .fit import parse_itb, synthesize_and_verify
from .samples import get_sample, list_samples, sample_bytes, sample_catalog
from .itbsamples import (
    get_itb_sample,
    itb_sample_catalog,
)
from .engine import (
    BaseInUse,
    ItbBindingRejected,
    ItbInUse,
    ItbValidationRejected,
    NotFound,
    OrderRejected,
    SlotItbAlreadyBound,
    Store,
    ValidationRejected,
    base_reservation_map,
    base_view,
    slot_view,
)

WEB_INDEX = Path(__file__).parent / "web" / "index.html"
MAX_BODY_DEFAULT_MB = 128


# ---------------------------------------------------------------------------
# Report helpers
# ---------------------------------------------------------------------------


def validation_report(data: bytes) -> Dict[str, Any]:
    doc = parse_document(data)
    total_props = sum(len(n.props) for n in doc.nodes)
    phandles: Dict[str, int] = {}
    for n in doc.nodes:
        for p in n.props:
            if p.name == "phandle" and p.length == 4:
                from .dtbformat import read_u32
                phandles[n.path] = read_u32(p.value, 0)
    return {
        "ok": doc.ok,
        "error_count": len(doc.errors),
        "warning_count": len([d for d in doc.diagnostics if d.severity == "warning"]),
        "errors": [d.to_dict() for d in doc.errors],
        "warnings": [d.to_dict() for d in doc.diagnostics if d.severity == "warning"],
        "summary": {
            "size": len(data),
            "header": doc.header.as_dict() if doc.header else None,
            "node_count": len(doc.nodes),
            "property_count": total_props,
            "phandle_count": len(phandles),
            "phandles": phandles,
            "mem_reservation_count": len(doc.mem_reservations),
        },
    }


CATALOG: Dict[str, Any] = {
    "service": SERVICE_NAME,
    "version": __version__,
    "description": (
        "v17 Flattened Device Tree verification and chassis-slot derivation API. "
        "Validate headers/three blocks/alignment/bounds/overlap, node closure, "
        "sibling/property name uniqueness and phandle validity/uniqueness; "
        "create bases from built-in samples or uploads; bind slots and submit "
        "atomic property/status/reservation orders with cross-slot conflict "
        "arbitration; export byte-preserving derived .dtb files."
    ),
    "api_prefix": "/api/v1 (routes also work without the prefix)",
    "endpoints": [
        {"method": "GET", "path": "/healthz", "purpose": "liveness probe"},
        {"method": "GET", "path": "/", "purpose": "this catalog"},
        {"method": "GET", "path": "/openapi.json", "purpose": "minimal OpenAPI description"},
        {"method": "GET", "path": "/ui", "purpose": "browser console"},
        {"method": "GET", "path": "/api/v1/samples", "purpose": "list built-in samples (valid + 5 bad)"},
        {"method": "GET", "path": "/api/v1/samples/{id}", "purpose": "sample metadata"},
        {"method": "GET", "path": "/api/v1/samples/{id}/dtb", "purpose": "download sample .dtb"},
        {"method": "GET", "path": "/api/v1/samples/{id}/report", "purpose": "validate a sample, return offset-bearing diagnostics"},
        {"method": "POST", "path": "/api/v1/validate", "purpose": "stateless validation (raw octet-stream, JSON sample_id/data_b64/data_hex, or multipart file)"},
        {"method": "POST", "path": "/api/v1/bases", "purpose": "create base from sample_id / upload (multipart file or raw bytes or JSON)"},
        {"method": "GET", "path": "/api/v1/bases", "purpose": "list bases"},
        {"method": "GET", "path": "/api/v1/bases/{id}", "purpose": "base detail: header, blocks, tree, address map, phandles"},
        {"method": "DELETE", "path": "/api/v1/bases/{id}", "purpose": "delete base (409 while slots are bound)"},
        {"method": "GET", "path": "/api/v1/bases/{id}/dtb", "purpose": "download pristine base bytes"},
        {"method": "GET", "path": "/api/v1/bases/{id}/reservations", "purpose": "cross-slot reservation map and conflicts"},
        {"method": "POST", "path": "/api/v1/bases/{id}/slots", "purpose": "bind a new slot to the base (optional {\"slot_id\"})"},
        {"method": "GET", "path": "/api/v1/slots", "purpose": "list slots (?base_id=...)"},
        {"method": "GET", "path": "/api/v1/slots/{id}", "purpose": "slot detail with changes, reservations and effective address map"},
        {"method": "DELETE", "path": "/api/v1/slots/{id}", "purpose": "unbind slot and release its reservations"},
        {"method": "POST", "path": "/api/v1/slots/{id}/orders", "purpose": "atomically apply operations (set_property/set_status/remove_property/put_reservation/remove_reservation/reset)"},
        {"method": "POST", "path": "/api/v1/slots/{id}/dry-run", "purpose": "validate an order without committing"},
        {"method": "GET", "path": "/api/v1/slots/{id}/dtb", "purpose": "export the slot-derived legal v17 .dtb"},
        {"method": "GET", "path": "/api/v1/slots/{id}/export", "purpose": "export as JSON {data_b64, sha256, size}"},
        {"method": "GET", "path": "/api/v1/itbs/samples", "purpose": "list built-in ITB/FIT samples (valid + 5 bad categories + corrupt gzip)"},
        {"method": "GET", "path": "/api/v1/itbs/samples/{id}", "purpose": "ITB sample metadata (id aliases accepted)"},
        {"method": "GET", "path": "/api/v1/itbs/samples/{id}/itb", "purpose": "download a built-in sample .itb"},
        {"method": "GET", "path": "/api/v1/itbs/samples/{id}/report", "purpose": "validate an ITB sample with offset-bearing diagnostics"},
        {"method": "POST", "path": "/api/v1/itbs/validate", "purpose": "stateless ITB validation (raw bytes / multipart / JSON itb_sample_id|data_b64|data_hex)"},
        {"method": "POST", "path": "/api/v1/itbs", "purpose": "ingest an .itb (FIT) after full validation; bad packages return 422 and store nothing"},
        {"method": "GET", "path": "/api/v1/itbs", "purpose": "list stored ITB packages with binding counts"},
        {"method": "GET", "path": "/api/v1/itbs/{id}", "purpose": "ITB detail: external layout, images, compression, loads, sha256 results"},
        {"method": "DELETE", "path": "/api/v1/itbs/{id}", "purpose": "delete an ITB (409 itb_in_use while bound to slots)"},
        {"method": "GET", "path": "/api/v1/itbs/{id}/itb", "purpose": "download the pristine uploaded .itb"},
        {"method": "GET", "path": "/api/v1/itbs/{id}/report", "purpose": "full validation report of a stored ITB"},
        {"method": "GET", "path": "/api/v1/itbs/{id}/bindings", "purpose": "list slots bound to this ITB with load arbitration analysis"},
        {"method": "POST", "path": "/api/v1/itbs/{id}/bindings", "purpose": "bind ITB to {slot_id}; validates decompressed load intervals vs slot-derived tree"},
        {"method": "DELETE", "path": "/api/v1/itbs/{id}/bindings/{slot_id}", "purpose": "unbind one slot from the ITB (releases the binding)"},
        {"method": "POST", "path": "/api/v1/slots/{id}/itb", "purpose": "bind an ITB to the slot as {itb_id} (alias of ITB-centric binding)"},
        {"method": "DELETE", "path": "/api/v1/slots/{id}/itb", "purpose": "unbind the ITB from this slot (slot itself is kept)"},
        {"method": "GET", "path": "/api/v1/slots/{id}/itb-binding", "purpose": "current ITB binding + load-layout arbitration view"},
        {"method": "GET", "path": "/api/v1/slots/{id}/itb", "purpose": "export synthesized .itb: fdt replaced by this slot .dtb, lengths/offsets/sha256 updated, re-verified"},
        {"method": "GET", "path": "/api/v1/slots/{id}/itb/export", "purpose": "export synthesized .itb as JSON {data_b64, sha256, verified, ...}"},
    ],
    "order_operation_example": {
        "operations": [
            {"op": "set_status", "node": "/soc@10000000/i2c@10030000", "status": "okay"},
            {"op": "set_property", "node": "/", "name": "chassis-policy", "value": {"type": "string", "value": "dual-slot"}},
            {"op": "put_reservation", "name": "dma-pool", "mode": "shared", "start": 0x82000000, "size": 0x01000000},
        ]
    },
    "rules": [
        "Validation diagnostics include absolute byte offset + reason; a failed base/order mutates nothing.",
        "reg intervals decode with the parent's #address-cells/#size-cells (1 or 2 cells; defaults 1/1); positive size and no overflow required.",
        "A node is enabled iff its own and every ancestor's status is not exactly 'disabled' (absent status means enabled).",
        "Same-named shared regions across slots on one base must have identical intervals; different-named or exclusive regions must be pairwise disjoint.",
        "Slot reservations must lie inside an enabled /memory reg and must not overlap any other enabled node reg.",
        "Any conflict rejects the whole order (atomic). Bases with bound slots cannot be deleted.",
        "Export preserves untouched items' original order and bytes; unchanged slots export the pristine base blob.",
        "ITB external region starts at align4(totalsize); /images kernel/uncompressed fdt/optional ramdisk need "
        "4-aligned data-offset, positive non-overlapping in-bounds data-size, none or gzip (<=64MiB decompressed), "
        "1/2-cell load and sha256 hash@* verification.",
        "ITB-slot binding sizes the fdt from the slot .dtb, gzip images from bounded decompressed length and none "
        "images from data-size; load intervals must be overflow-free, disjoint, inside enabled /memory and clear of "
        "enabled regs and reservations. Bound slots re-run this arbitration on every later order; an ITB in use "
        "cannot be deleted, and unbinding (including slot deletion) releases the binding.",
        "ITB export substitutes the slot .dtb for the fdt payload, updates data-size/data-offset/sha256 and relayouts "
        "the external region; kernel/ramdisk payloads are preserved verbatim and the synthesized package is re-parsed "
        "and fully verified before download.",
    ],
}


def openapi_document() -> Dict[str, Any]:
    paths: Dict[str, Any] = {}
    for ep in CATALOG["endpoints"]:
        p = ep["path"].replace("/api/v1", "")
        if p == "/":
            continue
        paths.setdefault(p, {})[ep["method"].lower()] = {
            "summary": ep["purpose"],
            "responses": {"200": {"description": "OK"}, "4xx": {"description": "error JSON with code/reason/offset"}},
        }
    return {
        "openapi": "3.0.3",
        "info": {"title": SERVICE_NAME, "version": __version__,
                 "description": CATALOG["description"]},
        "servers": [{"url": "/api/v1"}, {"url": "/"}],
        "paths": paths,
    }


# ---------------------------------------------------------------------------
# Multipart parsing (minimal, stdlib only)
# ---------------------------------------------------------------------------


def parse_multipart(body: bytes, content_type: str) -> Dict[str, Dict[str, Any]]:
    m = re.search(r'boundary=(?:"([^"]+)"|([^;]+))', content_type)
    if not m:
        raise ValueError("multipart Content-Type missing boundary")
    boundary = b"--" + (m.group(1) or m.group(2)).strip().encode()
    parts = body.split(boundary)
    fields: Dict[str, Dict[str, Any]] = {}
    for part in parts:
        if not part or part in (b"--", b"--\r\n", b"\r\n", b"--\r\n"):
            continue
        if part.startswith(b"\r\n"):
            part = part[2:]
        if part.endswith(b"\r\n"):
            part = part[:-2]
        header_blob, sep, content = part.partition(b"\r\n\r\n")
        if not sep:
            continue
        headers: Dict[str, str] = {}
        for line in header_blob.decode("utf-8", "replace").split("\r\n"):
            if ":" in line:
                k, v = line.split(":", 1)
                headers[k.strip().lower()] = v.strip()
        cd = headers.get("content-disposition", "")
        name_m = re.search(r'name="([^"]*)"', cd)
        file_m = re.search(r'filename="([^"]*)"', cd)
        if not name_m:
            continue
        name = name_m.group(1)
        fields[name] = {
            "headers": headers,
            "data": content,
            "filename": file_m.group(1) if file_m else None,
        }
    return fields


def decode_json_payload(payload: Dict[str, Any]) -> Optional[bytes]:
    """Extract DTB bytes from a JSON control payload."""
    if "data_b64" in payload and payload["data_b64"] is not None:
        import base64
        return base64.b64decode(payload["data_b64"])
    if "data_hex" in payload and payload["data_hex"] is not None:
        return bytes.fromhex(str(payload["data_hex"]).replace(" ", "").replace("0x", ""))
    if "data" in payload and isinstance(payload["data"], list):
        return bytes(int(x) & 0xFF for x in payload["data"])
    if "content_b64" in payload:
        import base64
        return base64.b64decode(payload["content_b64"])
    return None


# ---------------------------------------------------------------------------
# Handler factory
# ---------------------------------------------------------------------------


def make_handler(store: Store, max_body_mb: int = MAX_BODY_DEFAULT_MB) -> type:
    max_body = max_body_mb * 1024 * 1024
    web_index_bytes = WEB_INDEX.read_bytes() if WEB_INDEX.exists() else b""

    class Handler(BaseHTTPRequestHandler):
        server_version = f"{SERVICE_NAME}/{__version__}"
        protocol_version = "HTTP/1.1"

        # --- quiet-ish logging -------------------------------------------------
        def log_message(self, fmt: str, *args: Any) -> None:
            try:
                print(f"[http] {self.address_string()} {fmt % args}", flush=True)
            except Exception:
                pass

        # --- response helpers --------------------------------------------------
        def _common_headers(self) -> None:
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Access-Control-Allow-Methods", "GET,POST,DELETE,OPTIONS")
            self.send_header("Access-Control-Allow-Headers",
                             "Content-Type,Authorization,X-Base-Name,X-Slot-Id,X-Itb-Name")
            self.send_header("Access-Control-Max-Age", "600")

        def send_json(self, status: int, obj: Any) -> None:
            body = json.dumps(obj, ensure_ascii=False, default=str).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self._common_headers()
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def send_bytes(self, status: int, data: bytes, content_type: str = "application/octet-stream",
                        filename: Optional[str] = None, extra_headers: Optional[Dict[str, str]] = None) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(data)))
            if filename:
                safe = re.sub(r"[^A-Za-z0-9_.-]+", "_", filename)
                self.send_header("Content-Disposition", f'attachment; filename="{safe}"')
            self._common_headers()
            for k, v in (extra_headers or {}).items():
                self.send_header(k, v)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(data)

        def send_error_json(self, status: int, code: str, message: str,
                            errors: Optional[List[Dict[str, Any]]] = None,
                            extra: Optional[Dict[str, Any]] = None) -> None:
            payload: Dict[str, Any] = {"ok": False, "error": {"code": code, "message": message}}
            if errors is not None:
                payload["errors"] = errors
            if extra:
                payload.update(extra)
            self.send_json(status, payload)

        # --- body reading ------------------------------------------------------
        def read_body(self) -> bytes:
            clen = self.headers.get("Content-Length")
            if clen is None:
                return b""
            try:
                length = int(clen)
            except ValueError:
                raise ValueError("invalid Content-Length")
            if length < 0:
                raise ValueError("invalid Content-Length")
            if length > max_body:
                raise _BodyTooLarge(length, max_body)
            return self.rfile.read(length)

        def read_json(self) -> Dict[str, Any]:
            body = self.read_body()
            if not body:
                return {}
            try:
                obj = json.loads(body.decode("utf-8"))
            except (json.JSONDecodeError, UnicodeDecodeError) as exc:
                raise ValueError(f"request body is not valid JSON: {exc}") from exc
            if not isinstance(obj, dict):
                raise ValueError("JSON request body must be an object")
            return obj

        def read_json_any(self) -> Any:
            """Like read_json but accepts a top-level list (e.g. a bare order)."""
            body = self.read_body()
            if not body:
                return {}
            try:
                return json.loads(body.decode("utf-8"))
            except (json.JSONDecodeError, UnicodeDecodeError) as exc:
                raise ValueError(f"request body is not valid JSON: {exc}") from exc

        @staticmethod
        def _ops_from_payload(payload: Any) -> Optional[List[Dict[str, Any]]]:
            if isinstance(payload, list):
                return payload
            if isinstance(payload, dict):
                ops = payload.get("operations") or payload.get("ops")
                if isinstance(ops, list):
                    return ops
            return None

        # --- routing -----------------------------------------------------------
        def do_OPTIONS(self) -> None:  # noqa: N802
            self.send_response(HTTPStatus.NO_CONTENT)
            self._common_headers()
            self.send_header("Content-Length", "0")
            self.end_headers()

        def do_HEAD(self) -> None:  # noqa: N802
            self.do_GET()

        def do_GET(self) -> None:  # noqa: N802
            self._dispatch("GET")

        def do_POST(self) -> None:  # noqa: N802
            self._dispatch("POST")

        def do_DELETE(self) -> None:  # noqa: N802
            self._dispatch("DELETE")

        def _route_path(self) -> str:
            parsed = urlparse(self.path)
            path = parsed.path
            if path.startswith("/api/v1"):
                path = path[len("/api/v1"):] or "/"
            elif path.startswith("/api/"):
                path = path[len("/api"):] or "/"
            return path

        def _query(self) -> Dict[str, str]:
            q = parse_qs(urlparse(self.path).query)
            return {k: v[0] for k, v in q.items()}

        def _dispatch(self, method: str) -> None:
            try:
                path = self._route_path()
                q = self._query()
                self._route(method, path, q)
            except _BodyTooLarge as exc:
                self.send_error_json(413, "payload_too_large",
                                     f"request body {exc.length} bytes exceeds limit {exc.limit}")
            except ValueError as exc:
                self.send_error_json(400, "bad_request", str(exc))
            except NotFound as exc:
                self.send_error_json(404, "not_found", str(exc))
            except BaseInUse as exc:
                self.send_error_json(409, "base_in_use", str(exc),
                                      extra={"base_id": exc.base_id, "slot_ids": exc.slot_ids})
            except ValidationRejected as exc:
                self.send_error_json(422, "dtb_validation_failed",
                                     "DTB validation failed; no base was created and state is unchanged",
                                     errors=exc.errors)
            except ItbValidationRejected as exc:
                self.send_error_json(422, "itb_validation_failed",
                                     "FIT/ITB validation failed; no ITB was stored and state is unchanged",
                                     errors=exc.errors)
            except ItbBindingRejected as exc:
                self.send_error_json(422, "itb_binding_rejected",
                                     "ITB-slot binding rejected as a whole; no binding/state changed",
                                     errors=exc.errors)
            except SlotItbAlreadyBound as exc:
                self.send_error_json(409, "slot_itb_already_bound", str(exc),
                                     extra={"slot_id": exc.slot_id, "itb_id": exc.itb_id})
            except ItbInUse as exc:
                self.send_error_json(409, "itb_in_use", str(exc),
                                     extra={"itb_id": exc.itb_id, "slot_ids": exc.slot_ids})
            except OrderRejected as exc:
                self.send_error_json(422, "order_rejected",
                                     "order rejected as a whole; slot state is unchanged",
                                     errors=exc.errors)
            except Exception as exc:  # pragma: no cover - defensive last resort
                traceback.print_exc()
                try:
                    self.send_error_json(500, "internal_error", f"{type(exc).__name__}: {exc}")
                except Exception:
                    pass

        # --- route table -------------------------------------------------------
        def _route(self, method: str, path: str, q: Dict[str, str]) -> None:
            # Top-level informational routes
            if path == "/" and method == "GET":
                return self.send_json(200, CATALOG)
            if path in ("/healthz", "/health") and method == "GET":
                return self.send_json(200, {"status": "ok", "service": SERVICE_NAME, "version": __version__})
            if path == "/openapi.json" and method == "GET":
                return self.send_json(200, openapi_document())
            if path in ("/ui", "/ui/", "/ui/index.html") and method == "GET":
                if web_index_bytes:
                    return self.send_bytes(200, web_index_bytes, "text/html; charset=utf-8")
                return self.send_error_json(404, "not_found", "web console not bundled")

            # Samples
            if path == "/samples" and method == "GET":
                return self.send_json(200, {"samples": sample_catalog()})
            m = re.fullmatch(r"/samples/([A-Za-z0-9_.-]+)(/(dtb|report))?", path)
            if m and method == "GET":
                sid, suffix = m.group(1), m.group(3)
                sample = get_sample(sid)
                if sample is None:
                    # Compatibility shim: ITB samples are also reachable through
                    # the generic samples item route (their bytes are FDT/ITB).
                    itb_sample = get_itb_sample(sid)
                    if itb_sample is not None:
                        data = itb_sample.bytes()
                        if suffix == "dtb":
                            return self.send_bytes(200, data, "application/octet-stream",
                                                   filename=f"{itb_sample.id}.itb")
                        if suffix == "report":
                            return self.send_json(200, {"sample_id": itb_sample.id,
                                                        "kind": "itb",
                                                        **parse_itb(data).to_dict()})
                        return self.send_json(200, {
                            "id": itb_sample.id, "kind": "itb", "title": itb_sample.title,
                            "category": itb_sample.category,
                            "description": itb_sample.description,
                            "expected_codes": itb_sample.expected_codes, "size": len(data),
                            "endpoints": {"itb": f"/api/v1/itbs/samples/{itb_sample.id}/itb",
                                          "report": f"/api/v1/itbs/samples/{itb_sample.id}/report"},
                        })
                    raise NotFound("sample", sid)
                if suffix == "dtb":
                    return self.send_bytes(200, sample.bytes(), "application/octet-stream",
                                           filename=f"{sample.id}.dtb")
                data = sample.bytes()
                if suffix == "report":
                    return self.send_json(200, {"sample_id": sid, **validation_report(data)})
                return self.send_json(200, {
                    "id": sample.id, "title": sample.title, "category": sample.category,
                    "description": sample.description, "expected_codes": sample.expected_codes,
                    "size": len(sample.bytes()),
                    "endpoints": {"dtb": f"/api/v1/samples/{sid}/dtb",
                                 "report": f"/api/v1/samples/{sid}/report"},
                })

            # ---------------- FIT / ITB packages --------------------------
            if path in ("/itbs/samples", "/itb/samples", "/fit/samples", "/fits/samples") \
                    and method == "GET":
                return self.send_json(200, {"samples": itb_sample_catalog()})

            m = re.fullmatch(
                r"/(?:itbs|itb|fits|fit)/samples/([A-Za-z0-9_.-]+)(/(itb|report))?", path)
            if m and method == "GET":
                sid, suffix = m.group(1), m.group(3)
                sample = get_itb_sample(sid)
                if sample is None:
                    raise NotFound("itb_sample", sid)
                if suffix == "itb":
                    return self.send_bytes(200, sample.bytes(), "application/octet-stream",
                                           filename=f"{sample.id}.itb")
                data = sample.bytes()
                if suffix == "report":
                    return self.send_json(200, {"sample_id": sample.id,
                                                **parse_itb(data).to_dict()})
                return self.send_json(200, {
                    "id": sample.id, "aliases": sample.aliases, "title": sample.title,
                    "category": sample.category, "description": sample.description,
                    "expected_codes": sample.expected_codes, "size": len(data),
                    "endpoints": {"itb": f"/api/v1/itbs/samples/{sample.id}/itb",
                                 "report": f"/api/v1/itbs/samples/{sample.id}/report"},
                })

            if path in ("/itbs/validate", "/itb/validate", "/fit/validate") and method == "POST":
                return self._handle_itb_validate()

            if path in ("/itbs", "/itb", "/fits", "/fit") and method == "GET":
                out = []
                for itb in store.list_itbs():
                    v = itb_view(itb)
                    users = store.slots_bound_to_itb(itb.id)
                    v["binding_count"] = len(users)
                    v["in_use"] = bool(users)
                    v["bound_slots"] = [s.id for s in users]
                    out.append(v)
                return self.send_json(200, {"itbs": out})

            if path in ("/itbs", "/itb", "/fits", "/fit") and method == "POST":
                return self._create_itb()

            # ITB item: detail / delete / original download / stored report
            m = re.fullmatch(r"/(?:itbs|itb|fits|fit)/([A-Za-z0-9_.-]+)", path)
            if m:
                iid = m.group(1)
                itb = store.get_itb(iid)  # 404 when missing
                if method == "GET":
                    users = store.slots_bound_to_itb(iid)
                    v = itb_view(itb, detailed=True)
                    v["binding_count"] = len(users)
                    v["in_use"] = bool(users)
                    v["bound_slots"] = [s.id for s in users]
                    return self.send_json(200, {"itb": v})
                if method == "DELETE":
                    store.delete_itb(iid)  # 409 itb_in_use while bound
                    return self.send_json(200, {"ok": True, "deleted": iid})

            m = re.fullmatch(r"/(?:itbs|itb|fits|fit)/([A-Za-z0-9_.-]+)/(itb|download)", path)
            if m and method == "GET":
                itb = store.get_itb(m.group(1))
                return self.send_bytes(200, itb.data, "application/octet-stream",
                                       filename=f"{itb.id}.itb",
                                       extra_headers={"X-ITB-Sha256": itb.sha256})

            m = re.fullmatch(r"/(?:itbs|itb|fits|fit)/([A-Za-z0-9_.-]+)/report", path)
            if m and method == "GET":
                itb = store.get_itb(m.group(1))
                return self.send_json(200, {"itb_id": itb.id, **itb.report.to_dict()})

            # ITB <-> slot bindings (ITB-centric)
            m = re.fullmatch(r"/(?:itbs|itb|fits|fit)/([A-Za-z0-9_.-]+)/bindings", path)
            if m:
                iid = m.group(1)
                itb = store.get_itb(iid)
                if method == "GET":
                    bindings = []
                    for s in store.slots_bound_to_itb(iid):
                        view = store.itb_binding_view(s)
                        bindings.append({"slot_id": s.id, "base_id": s.base_id,
                                          "bound_at": s.itb_bound_at, "binding": view})
                    return self.send_json(200, {"itb_id": iid, "bindings": bindings})
                if method == "POST":
                    payload = self._optional_json()
                    sid = payload.get("slot_id") or payload.get("slot") or payload.get("id")
                    if not sid:
                        return self.send_error_json(400, "bad_request",
                                                    "binding requires {'slot_id': '<slot id>'}")
                    try:
                        slot, analysis = store.bind_slot_itb(iid, str(sid))
                    except ValueError as exc:
                        return self.send_error_json(400, "bad_slot_id", str(exc))
                    b = store.get_base(slot.base_id)
                    return self.send_json(201, {
                        "ok": True,
                        "binding": {"itb_id": iid, "slot_id": slot.id,
                                    "bound_at": slot.itb_bound_at, "analysis": analysis},
                        "slot": slot_view(slot, b),
                        "message": f"itb {iid} bound to slot {slot.id}",
                    })

            m = re.fullmatch(
                r"/(?:itbs|itb|fits|fit)/([A-Za-z0-9_.-]+)/bindings/([A-Za-z0-9_.-]+)", path)
            if m and method == "DELETE":
                iid, sid = m.group(1), m.group(2)
                itb = store.get_itb(iid)
                slot = store.get_slot(sid)
                if slot.itb_id != iid:
                    raise NotFound("itb_binding", f"{iid}@{sid}")
                store.unbind_slot_itb(sid)
                return self.send_json(200, {"ok": True, "unbound_itb": iid, "slot_id": sid})

            # Compatibility alias: ITB-centric /slots collection style.
            m = re.fullmatch(r"/(?:itbs|itb|fits|fit)/([A-Za-z0-9_.-]+)/slots", path)
            if m:
                iid = m.group(1)
                itb = store.get_itb(iid)
                if method == "GET":
                    bindings = []
                    for s in store.slots_bound_to_itb(iid):
                        bindings.append({"slot_id": s.id, "base_id": s.base_id,
                                          "bound_at": s.itb_bound_at})
                    return self.send_json(200, {"itb_id": iid, "slots": bindings})
                if method == "POST":
                    payload = self._optional_json()
                    sid = payload.get("slot_id") or payload.get("slot") or payload.get("id")
                    if not sid:
                        return self.send_error_json(400, "bad_request",
                                                    "binding requires {'slot_id': '<slot id>'}")
                    slot, analysis = store.bind_slot_itb(iid, str(sid))
                    b = store.get_base(slot.base_id)
                    return self.send_json(201, {"ok": True,
                                                 "binding": {"itb_id": iid, "slot_id": slot.id,
                                                             "analysis": analysis},
                                                 "slot": slot_view(slot, b)})

            m = re.fullmatch(r"/(?:itbs|itb|fits|fit)/([A-Za-z0-9_.-]+)/bind", path)
            if m and method == "POST":
                payload = self._optional_json()
                sid = payload.get("slot_id") or payload.get("slot") or payload.get("id")
                if not sid:
                    return self.send_error_json(400, "bad_request",
                                                "binding requires {'slot_id': '<slot id>'}")
                slot, analysis = store.bind_slot_itb(m.group(1), str(sid))
                b = store.get_base(slot.base_id)
                return self.send_json(201, {"ok": True,
                                             "binding": {"itb_id": m.group(1), "slot_id": slot.id,
                                                         "analysis": analysis},
                                             "slot": slot_view(slot, b)})

            # Slot-centric ITB binding view / synthesized export
            m = re.fullmatch(r"/slots/([A-Za-z0-9_.-]+)/itb/export", path)
            if m and method == "GET":
                sid = m.group(1)
                slot = store.get_slot(sid)
                data = self._render_slot_itb(slot)
                import base64, hashlib
                verified_report = parse_itb(data)
                return self.send_json(200, {
                    "slot_id": sid, "itb_id": slot.itb_id, "size": len(data),
                    "sha256": hashlib.sha256(data).hexdigest(),
                    "verified": verified_report.ok,
                    "verification_error_count": len(verified_report.errors),
                    "verification_errors": [d.to_dict() for d in verified_report.errors],
                    "data_b64": base64.b64encode(data).decode("ascii"),
                    "download": f"/api/v1/slots/{sid}/itb",
                })

            m = re.fullmatch(r"/slots/([A-Za-z0-9_.-]+)/itb-binding", path)
            if m and method == "GET":
                sid = m.group(1)
                slot = store.get_slot(sid)
                view = store.itb_binding_view(slot)
                if view is None:
                    raise NotFound("itb_binding", sid)
                return self.send_json(200, {"slot_id": sid, "itb_binding": view})

            m = re.fullmatch(r"/slots/([A-Za-z0-9_.-]+)/itb(?:/download)?", path)
            if m:
                sid = m.group(1)
                slot = store.get_slot(sid)
                if method == "GET":
                    data = self._render_slot_itb(slot)
                    import hashlib
                    return self.send_bytes(
                        200, data, "application/octet-stream",
                        filename=f"{sid}-slot.itb",
                        extra_headers={"X-ITB-Sha256": hashlib.sha256(data).hexdigest(),
                                       "X-ITB-Synthesized": "slot-fdt"})
                if method == "POST":
                    payload = self.read_json()
                    iid = payload.get("itb_id") or payload.get("itb") or payload.get("id")
                    if not iid:
                        return self.send_error_json(400, "bad_request",
                                                    "POST /slots/{id}/itb requires {'itb_id': '<itb id>'}")
                    slot2, analysis = store.bind_slot_itb(str(iid), sid)
                    b = store.get_base(slot2.base_id)
                    return self.send_json(201, {"ok": True,
                                                 "binding": {"itb_id": str(iid), "slot_id": sid,
                                                              "analysis": analysis},
                                                 "slot": slot_view(slot2, b)})
                if method == "DELETE":
                    if not slot.itb_id:
                        raise NotFound("itb_binding", sid)
                    released = slot.itb_id
                    store.unbind_slot_itb(sid)
                    return self.send_json(200, {"ok": True, "unbound_itb": released,
                                                 "slot_id": sid})

            # Short alias for the slot-centric bind/unbind action.
            m = re.fullmatch(r"/slots/([A-Za-z0-9_.-]+)/itb-bind", path)
            if m and method == "POST":
                sid = m.group(1)
                slot = store.get_slot(sid)
                payload = self.read_json()
                iid = payload.get("itb_id") or payload.get("itb") or payload.get("id")
                if not iid:
                    return self.send_error_json(400, "bad_request",
                                                "POST /slots/{id}/itb-bind requires {'itb_id': '...'}")
                slot2, analysis = store.bind_slot_itb(str(iid), sid)
                b = store.get_base(slot2.base_id)
                return self.send_json(201, {"ok": True,
                                             "binding": {"itb_id": str(iid), "slot_id": sid,
                                                          "analysis": analysis},
                                             "slot": slot_view(slot2, b)})
            if m and method == "DELETE":
                sid = m.group(1)
                slot = store.get_slot(sid)
                if not slot.itb_id:
                    raise NotFound("itb_binding", sid)
                released = slot.itb_id
                store.unbind_slot_itb(sid)
                return self.send_json(200, {"ok": True, "unbound_itb": released, "slot_id": sid})

            # Stateless validation (plus common aliases)
            if path in ("/validate", "/verify", "/dtb/validate") and method == "POST":
                return self._handle_validate()

            # Bases collection
            if path == "/bases" and method == "GET":
                bases = []
                for b in store.list_bases():
                    v = base_view(b)
                    users = store.slots_for_base(b.id)
                    v["slot_count"] = len(users)
                    v["in_use"] = bool(users)
                    bases.append(v)
                return self.send_json(200, {"bases": bases})
            if path == "/bases" and method == "POST":
                return self._create_base()

            # Base item routes
            m = re.fullmatch(r"/bases/([A-Za-z0-9_.-]+)(/(dtb|reservations|slots))?", path)
            if m:
                bid, suffix = m.group(1), m.group(3)
                base = store.get_base(bid)  # raises 404
                if suffix is None and method == "GET":
                    v = base_view(base, detailed=True)
                    users = store.slots_for_base(bid)
                    v["slot_count"] = len(users)
                    v["in_use"] = bool(users)
                    v["bound_slots"] = [s.id for s in users]
                    return self.send_json(200, {"base": v})
                if suffix is None and method == "DELETE":
                    store.delete_base(bid)
                    return self.send_json(200, {"ok": True, "deleted": bid})
                if suffix == "dtb" and method == "GET":
                    return self.send_bytes(200, base.data, "application/octet-stream",
                                           filename=f"{base.id}.dtb")
                if suffix == "reservations" and method == "GET":
                    return self.send_json(200, base_reservation_map(store, bid))
                if suffix == "slots" and method == "GET":
                    slots = store.list_slots(bid)
                    return self.send_json(200, {"base_id": bid,
                                                "slots": [slot_view(s, base) for s in slots]})
                if suffix == "slots" and method == "POST":
                    payload = self._optional_json()
                    sid = payload.get("slot_id") or payload.get("id")
                    try:
                        slot = store.bind_slot(bid, str(sid) if sid else None)
                    except ValueError as exc:
                        return self.send_error_json(400, "bad_slot_id", str(exc))
                    return self.send_json(201, {"ok": True, "slot": slot_view(slot, base),
                                                "message": f"slot {slot.id} bound to base {bid}"})

            # Slots collection
            if path == "/slots" and method == "GET":
                bid = q.get("base_id")
                slots = store.list_slots(bid)
                out = []
                for s in slots:
                    b = store.get_base(s.base_id)
                    out.append(slot_view(s, b))
                return self.send_json(200, {"slots": out})
            if path == "/slots" and method == "POST":
                # Flat binding alias: {"base_id": "<id>", "slot_id": optional}
                payload = self.read_json()
                bid = payload.get("base_id") or payload.get("base")
                if not bid:
                    return self.send_error_json(400, "bad_request",
                                                "POST /slots requires {'base_id': '<base id>'}")
                sid = payload.get("slot_id") or payload.get("id")
                try:
                    slot = store.bind_slot(str(bid), str(sid) if sid else None)
                except ValueError as exc:
                    return self.send_error_json(400, "bad_slot_id", str(exc))
                b = store.get_base(slot.base_id)
                return self.send_json(201, {"ok": True, "slot": slot_view(slot, b),
                                             "message": f"slot {slot.id} bound to base {slot.base_id}"})

            # Slot item routes
            m = re.fullmatch(r"/slots/([A-Za-z0-9_.-]+)(/(orders|dry-run|dtb|export))?", path)
            if m:
                sid, suffix = m.group(1), m.group(3)
                slot = store.get_slot(sid)
                base = store.get_base(slot.base_id)
                if suffix is None and method == "GET":
                    return self.send_json(200, {"slot": slot_view(slot, base)})
                if suffix is None and method == "DELETE":
                    released = store.unbind_slot(sid)
                    return self.send_json(200, {"ok": True, "unbound": sid, "base_id": released.base_id,
                                                "released_reservations": list(released.reservations.keys())})
                if suffix == "orders" and method == "POST":
                    payload = self.read_json_any()
                    ops = self._ops_from_payload(payload)
                    result = store.submit_order(sid, ops if ops is not None else [], dry_run=False)
                    return self.send_json(200, result)
                if suffix == "dry-run" and method == "POST":
                    payload = self.read_json_any()
                    ops = self._ops_from_payload(payload)
                    result = store.submit_order(sid, ops if ops is not None else [], dry_run=True)
                    return self.send_json(200, result)
                if suffix == "dtb" and method == "GET":
                    data = self._render_slot_dtb(slot)
                    return self.send_bytes(200, data, "application/octet-stream",
                                           filename=f"{sid}-derived.dtb",
                                           extra_headers={"X-DTB-Sha256": __import__("hashlib").sha256(data).hexdigest()})
                if suffix == "export" and method == "GET":
                    import base64, hashlib
                    data = self._render_slot_dtb(slot)
                    return self.send_json(200, {
                        "slot_id": sid, "base_id": slot.base_id, "size": len(data),
                        "sha256": hashlib.sha256(data).hexdigest(),
                        "data_b64": base64.b64encode(data).decode("ascii"),
                        "download": f"/api/v1/slots/{sid}/dtb",
                    })

            return self.send_error_json(404, "route_not_found", f"no route for {method} {path}",
                                         extra={"catalog": "/", "openapi": "/openapi.json"})

        # --- payload extraction ------------------------------------------------
        def _handle_validate(self) -> None:
            data = self._extract_upload_bytes(allow_sample=True)
            if data is None:
                return self.send_error_json(
                    400, "bad_request",
                    "provide raw DTB bytes (application/octet-stream), a multipart 'file', "
                    "or JSON {'sample_id': ...} / {'data_b64': ...} / {'data_hex': ...}")
            return self.send_json(200, validation_report(data))

        def _optional_json(self) -> Dict[str, Any]:
            ctype = self.headers.get("Content-Type", "")
            if "application/json" in ctype:
                return self.read_json()
            body = self.read_body()
            if not body:
                return {}
            try:
                obj = json.loads(body.decode("utf-8"))
                return obj if isinstance(obj, dict) else {}
            except Exception:
                return {}

        def _extract_upload_bytes(self, allow_sample: bool = True) -> Optional[bytes]:
            ctype = self.headers.get("Content-Type", "") or ""
            if "multipart/form-data" in ctype:
                body = self.read_body()
                fields = parse_multipart(body, ctype)
                if "file" in fields:
                    return fields["file"]["data"]
                for key in ("dtb", "blob", "data"):
                    if key in fields:
                        return fields[key]["data"]
                # maybe sample_id field only
                if "sample_id" in fields:
                    sid = fields["sample_id"]["data"].decode("utf-8").strip()
                    s = get_sample(sid)
                    if s:
                        return s.bytes()
                return None
            if "application/json" in ctype:
                payload = self.read_json()
                if allow_sample and payload.get("sample_id"):
                    s = get_sample(str(payload["sample_id"]))
                    if s is None:
                        raise NotFound("sample", str(payload["sample_id"]))
                    return s.bytes()
                data = decode_json_payload(payload)
                if data is not None:
                    return data
                # JSON may itself be the raw... no
                return None
            # Raw binary (octet-stream or unknown)
            body = self.read_body()
            return body if body else None

        def _create_base(self) -> None:
            ctype = self.headers.get("Content-Type", "") or ""
            name = self._query().get("name") or self.headers.get("X-Base-Name")
            sample_id: Optional[str] = None
            data: Optional[bytes] = None
            source = "upload"

            if "multipart/form-data" in ctype:
                body = self.read_body()
                fields = parse_multipart(body, ctype)
                if "file" in fields:
                    data = fields["file"]["data"]
                    fname = fields["file"].get("filename")
                    if not name and fname:
                        name = re.sub(r"\.dtb$", "", fname, flags=re.I)
                if "name" in fields:
                    name = fields["name"]["data"].decode("utf-8").strip() or name
                if "sample_id" in fields:
                    sample_id = fields["sample_id"]["data"].decode("utf-8").strip()
                if data is None and sample_id:
                    s = get_sample(sample_id)
                    if s is None:
                        raise NotFound("sample", sample_id)
                    data = s.bytes()
                    source = f"sample:{sample_id}"
            elif "application/json" in ctype:
                payload = self.read_json()
                name = name or payload.get("name")
                if payload.get("sample_id"):
                    sample_id = str(payload["sample_id"])
                    s = get_sample(sample_id)
                    if s is None:
                        raise NotFound("sample", sample_id)
                    data = s.bytes()
                    source = f"sample:{sample_id}"
                else:
                    data = decode_json_payload(payload)
                    if data is None and payload.get("data") is None:
                        raise ValueError("JSON body requires 'sample_id' or 'data_b64'/'data_hex'/'data'")
                    source = "upload-json"
            else:
                data = self.read_body()
                if not data:
                    raise ValueError("empty request body; upload a .dtb or choose a sample")
                source = "upload-raw"

            if data is None:
                raise ValueError("could not read DTB bytes from request")
            if not name:
                name = sample_id or f"upload-{len(data)}B"
            base = store.add_base(str(name), data, source=source, sample_id=sample_id)
            v = base_view(base, detailed=True)
            users = store.slots_for_base(base.id)
            v["slot_count"] = len(users)
            v["in_use"] = bool(users)
            self.send_json(201, {"ok": True, "base": v})

        def _render_slot_dtb(self, slot) -> bytes:
            from .dtbformat import render_derived
            base = store.get_base(slot.base_id)
            if not slot.changes:
                return base.data  # pristine bytes for untouched slot
            return render_derived(base.doc, slot.changes)

        # --- FIT / ITB payload extraction -------------------------------------
        def _handle_itb_validate(self) -> None:
            data = self._extract_itb_bytes()
            if data is None:
                return self.send_error_json(
                    400, "bad_request",
                    "provide raw .itb bytes (application/octet-stream), a multipart 'file', "
                    "or JSON {'itb_sample_id': ...} / {'sample_id': ...} / "
                    "{'data_b64': ...} / {'data_hex': ...}")
            report = parse_itb(data)
            self.send_json(200, {"ok": report.ok, **report.to_dict()})

        def _extract_itb_bytes(self) -> Optional[bytes]:
            ctype = self.headers.get("Content-Type", "") or ""
            if "multipart/form-data" in ctype:
                body = self.read_body()
                fields = parse_multipart(body, ctype)
                for key in ("file", "itb", "blob", "data"):
                    if key in fields:
                        return fields[key]["data"]
                if "itb_sample_id" in fields or "sample_id" in fields:
                    key = "itb_sample_id" if "itb_sample_id" in fields else "sample_id"
                    sid = fields[key]["data"].decode("utf-8").strip()
                    s = get_itb_sample(sid)
                    if s:
                        return s.bytes()
                    raise NotFound("itb_sample", sid)
                return None
            if "application/json" in ctype:
                payload = self.read_json()
                sid = payload.get("itb_sample_id") or payload.get("itb_sample") \
                    or payload.get("fit_sample_id") or payload.get("sample_id")
                if sid:
                    s = get_itb_sample(str(sid))
                    if s is None:
                        raise NotFound("itb_sample", str(sid))
                    return s.bytes()
                data = decode_json_payload(payload)
                if data is not None:
                    return data
                return None
            body = self.read_body()
            return body if body else None

        def _create_itb(self) -> None:
            ctype = self.headers.get("Content-Type", "") or ""
            name = self._query().get("name") or self.headers.get("X-Itb-Name") \
                or self.headers.get("X-Base-Name")
            sample_id: Optional[str] = None
            data: Optional[bytes] = None
            source = "upload"

            if "multipart/form-data" in ctype:
                body = self.read_body()
                fields = parse_multipart(body, ctype)
                if "file" in fields:
                    data = fields["file"]["data"]
                    fname = fields["file"].get("filename")
                    if not name and fname:
                        name = re.sub(r"\.itb$", "", fname, flags=re.I)
                if "name" in fields:
                    name = fields["name"]["data"].decode("utf-8").strip() or name
                sid_field = fields.get("itb_sample_id") or fields.get("sample_id")
                if sid_field:
                    sample_id = sid_field["data"].decode("utf-8").strip()
                if data is None and sample_id:
                    s = get_itb_sample(sample_id)
                    if s is None:
                        raise NotFound("itb_sample", sample_id)
                    data = s.bytes()
                    source = f"itb-sample:{sample_id}"
            elif "application/json" in ctype:
                payload = self.read_json()
                name = name or payload.get("name")
                sid = payload.get("itb_sample_id") or payload.get("itb_sample") \
                    or payload.get("sample_id")
                if sid:
                    sample_id = str(sid)
                    s = get_itb_sample(sample_id)
                    if s is None:
                        raise NotFound("itb_sample", sample_id)
                    data = s.bytes()
                    source = f"itb-sample:{sample_id}"
                else:
                    data = decode_json_payload(payload)
                    if data is None:
                        raise ValueError(
                            "JSON body requires 'itb_sample_id' (or 'sample_id' of an ITB sample) "
                            "or 'data_b64'/'data_hex'/'data'")
                    source = "upload-json"
            else:
                data = self.read_body()
                if not data:
                    raise ValueError("empty request body; upload an .itb or choose an ITB sample")
                source = "upload-raw"

            if data is None:
                raise ValueError("could not read ITB bytes from request")
            if not name:
                name = sample_id or f"upload-itb-{len(data)}B"
            itb = store.add_itb(str(name), data, source=source, sample_id=sample_id)
            users = store.slots_bound_to_itb(itb.id)
            v = itb_view(itb, detailed=True)
            v["binding_count"] = len(users)
            v["in_use"] = bool(users)
            v["bound_slots"] = [s.id for s in users]
            self.send_json(201, {"ok": True, "itb": v})

        def _render_slot_itb(self, slot) -> bytes:
            if not slot.itb_id:
                raise NotFound("itb_binding", slot.id)
            itb = store.get_itb(slot.itb_id)
            fdt = self._render_slot_dtb(slot)
            out, verified = synthesize_and_verify(itb.report, fdt)
            if not verified.ok:
                # Synthesis must always re-verify; a failure here is a service
                # defect, not a client state error.  Keep the process alive.
                raise RuntimeError(
                    "synthesized ITB failed re-verification: "
                    + "; ".join(f"{d.code}@{d.offset}: {d.reason}" for d in verified.errors))
            return out

    return Handler


def itb_view(itb, detailed: bool = False) -> Dict[str, Any]:
    """Serialization for a stored ITB resource."""
    report = itb.report
    view: Dict[str, Any] = {
        "id": itb.id,
        "name": itb.name,
        "source": itb.source,
        "sample_id": itb.sample_id,
        "created_at": itb.created_at,
        "size": len(itb.data),
        "sha256": itb.sha256,
        "ok": report.ok,
        "error_count": len(report.errors),
        "warning_count": len(report.warnings),
        "ext_start": report.ext_start,
        "totalsize": report.totalsize,
        "images": [im.to_dict() for im in report.images],
        "errors": [d.to_dict() for d in report.errors],
        "warnings": [d.to_dict() for d in report.warnings],
        "download": f"/api/v1/itbs/{itb.id}/itb",
    }
    if detailed:
        view["report"] = report.to_dict()
    return view


class _BodyTooLarge(Exception):
    def __init__(self, length: int, limit: int):
        self.length, self.limit = length, limit
        super().__init__(f"body {length} > {limit}")


def create_server(host: str = "0.0.0.0", port: int = 8000,
                  store: Optional[Store] = None, max_body_mb: int = MAX_BODY_DEFAULT_MB) -> ThreadingHTTPServer:
    store = store or Store()
    handler = make_handler(store, max_body_mb)
    httpd = ThreadingHTTPServer((host, port), handler)
    httpd.daemon_threads = True
    httpd.store = store  # type: ignore[attr-defined]
    return httpd

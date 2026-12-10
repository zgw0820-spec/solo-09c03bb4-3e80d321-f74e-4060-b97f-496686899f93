"""FIT (Flattened Image Tree) ``.itb`` parsing, validation and synthesis.

An ``.itb`` is a v17 FDT (the FIT tree, with ``/images`` and usually
``/configurations``) followed by an *external data region*.  Per the
platform convention implemented here:

* the external region starts at ``align4(header.totalsize)`` of the FIT FDT;
* every image under ``/images`` addresses its payload with ``data-offset``
  (relative to that region start, 4-byte aligned) and a positive
  ``data-size``;
* payload ranges must be in bounds and pairwise disjoint;
* ``compression`` is ``none`` or ``gzip``; a gzip payload is streamed with a
  bounded output counter (never buffered whole) and must decompress to at
  most :data:`GZIP_MAX_OUTPUT` (64 MiB);
* ``load`` is a 1-cell (u32) or 2-cell (u64) address;
* each ``hash@*`` child carrying ``algo = "sha256"`` must hold the raw
  32-byte SHA-256 of the image's *stored* payload (compressed bytes when
  the image is gzip-compressed, matching FIT/u-boot semantics).

Synthesis replaces the ``fdt`` image payload with a slot-derived ``.dtb``,
rewrites that image's ``data-size`` / ``data-offset`` and its sha256
``value`` properties (same encoded width as the originals), recomputes the
external layout and leaves every other payload byte untouched.  The result
is re-parsed and fully re-verified before it leaves the service.

Only the Python standard library is used.
"""

from __future__ import annotations

import hashlib
import zlib
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from .dtbformat import (
    FDT_MAGIC,
    align4,
    be_u32,
    be_u64,
    read_u32,
    read_u64,
)
from .dtbparse import Diagnostic, Node, Prop, parse_document

ITB_EXT_ALIGN = 4
GZIP_MAGIC = b"\x1f\x8b"
GZIP_WBITS = 16 + zlib.MAX_WBITS  # 31: gzip framing
GZIP_MAX_OUTPUT = 64 * 1024 * 1024  # 64 MiB decompressed ceiling
GZIP_COUNT_CHUNK = 64 * 1024
HASH_SHA256_LEN = 32

ROLE_KERNEL = "kernel"
ROLE_FDT = "fdt"
ROLE_RAMDISK = "ramdisk"
ROLE_OTHER = "other"

_ROLE_BY_TYPE = {
    "kernel": ROLE_KERNEL,
    "kernel_image": ROLE_KERNEL,
    "flat_dt": ROLE_FDT,
    "fdt": ROLE_FDT,
    "device_tree": ROLE_FDT,
    "ramdisk": ROLE_RAMDISK,
    "initrd": ROLE_RAMDISK,
}
_ROLE_BY_NAME = {
    "kernel": ROLE_KERNEL,
    "fdt": ROLE_FDT,
    "flat_dt": ROLE_FDT,
    "ramdisk": ROLE_RAMDISK,
    "initrd": ROLE_RAMDISK,
}


# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------


@dataclass
class FitHash:
    node_path: str
    node_name: str
    algo: Optional[str]
    algo_offset: Optional[int]
    value_offset: Optional[int]  # absolute file offset of the value bytes
    token_offset: int
    stored: Optional[bytes] = None
    actual: Optional[bytes] = None
    ok: bool = False
    checked: bool = False
    code: Optional[str] = None
    reason: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "node": self.node_path,
            "name": self.node_name,
            "algo": self.algo,
            "value_offset": self.value_offset,
            "token_offset": self.token_offset,
            "checked": self.checked,
            "ok": self.ok,
            "expected_sha256": self.stored.hex() if self.stored is not None else None,
            "actual_sha256": self.actual.hex() if self.actual is not None else None,
            "code": self.code,
            "reason": self.reason,
        }


@dataclass
class FitImage:
    node_path: str
    node_name: str
    role: str
    role_source: str  # "type" | "name" | "none"
    begin_offset: int
    data_offset: Optional[int] = None
    data_offset_cells: Optional[int] = None
    data_offset_value_offset: Optional[int] = None
    data_size: Optional[int] = None
    data_size_cells: Optional[int] = None
    data_size_value_offset: Optional[int] = None
    compression: str = "none"
    compression_value_offset: Optional[int] = None
    load: Optional[int] = None
    load_cells: Optional[int] = None
    load_value_offset: Optional[int] = None
    entry: Optional[int] = None
    ext_start: int = 0
    abs_start: Optional[int] = None
    abs_end: Optional[int] = None
    stored_size: Optional[int] = None
    decompressed_size: Optional[int] = None
    effective_size: Optional[int] = None
    gzip_ok: bool = True
    hashes: List[FitHash] = field(default_factory=list)

    def interval(self) -> Optional[Tuple[int, int]]:
        if self.load is None or self.effective_size is None:
            return None
        return (self.load, self.load + self.effective_size)

    def to_dict(self) -> Dict[str, Any]:
        iv = self.interval()
        return {
            "path": self.node_path,
            "node": self.node_name,
            "role": self.role,
            "role_source": self.role_source,
            "begin_offset": self.begin_offset,
            "data_offset": self.data_offset,
            "data_offset_cells": self.data_offset_cells,
            "data_offset_offset": self.data_offset_value_offset,
            "data_size": self.data_size,
            "data_size_cells": self.data_size_cells,
            "data_size_offset": self.data_size_value_offset,
            "ext_start": self.ext_start,
            "payload_abs_start": self.abs_start,
            "payload_abs_end": self.abs_end,
            "compression": self.compression,
            "compression_offset": self.compression_value_offset,
            "load": self.load,
            "load_cells": self.load_cells,
            "load_offset": self.load_value_offset,
            "entry": self.entry,
            "stored_size": self.stored_size,
            "decompressed_size": self.decompressed_size,
            "effective_load_size": self.effective_size,
            "load_interval": (
                {"start": iv[0], "end": iv[1],
                 "start_hex": f"0x{iv[0]:x}", "end_hex": f"0x{iv[1]:x}"}
                if iv else None
            ),
            "gzip_ok": self.gzip_ok,
            "hashes": [h.to_dict() for h in self.hashes],
        }


@dataclass
class FitReport:
    data: bytes
    doc: Any
    ext_start: int
    totalsize: Optional[int]
    images: List[FitImage]
    diagnostics: List[Diagnostic] = field(default_factory=list)

    @property
    def errors(self) -> List[Diagnostic]:
        return [d for d in self.diagnostics if d.severity == "error"]

    @property
    def warnings(self) -> List[Diagnostic]:
        return [d for d in self.diagnostics if d.severity == "warning"]

    @property
    def ok(self) -> bool:
        return not self.errors

    def image(self, role: str) -> Optional[FitImage]:
        for im in self.images:
            if im.role == role:
                return im
        return None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "ok": self.ok,
            "error_count": len(self.errors),
            "warning_count": len(self.warnings),
            "errors": [d.to_dict() for d in self.errors],
            "warnings": [d.to_dict() for d in self.warnings],
            "summary": {
                "size": len(self.data),
                "magic": f"0x{read_u32(self.data, 0):08x}" if len(self.data) >= 4 else None,
                "totalsize": self.totalsize,
                "ext_start": self.ext_start,
                "ext_region_size": max(0, len(self.data) - self.ext_start),
                "image_count": len(self.images),
                "images": [im.to_dict() for im in self.images],
                "container_header": self.doc.header.as_dict() if self.doc is not None and self.doc.header else None,
            },
        }


# ---------------------------------------------------------------------------
# Low level helpers
# ---------------------------------------------------------------------------


def _diag(code: str, reason: str, offset: Optional[int] = None,
          details: Optional[Dict[str, Any]] = None,
          severity: str = "error") -> Diagnostic:
    return Diagnostic(code=code, reason=reason, offset=offset,
                      severity=severity, details=details or {})


def _prop_string(prop: Optional[Prop]) -> Optional[str]:
    if prop is None:
        return None
    return prop.value.rstrip(b"\x00").decode("utf-8", "replace").strip()


def _decode_cell_int(prop: Prop) -> Tuple[Optional[int], Optional[int], Optional[Diagnostic]]:
    """Decode an integer property encoded as 1 u32 or 2 u32 cells (u64)."""
    if prop.length == 4:
        return read_u32(prop.value, 0), 1, None
    if prop.length == 8:
        return read_u64(prop.value, 0), 2, None
    return None, None, _diag(
        "itb_bad_cell_width",
        f"property '{prop.name}' at file offset {prop.data_offset} is {prop.length} bytes; "
        "expected exactly 4 (1 cell) or 8 (2 cells)",
        offset=prop.data_offset,
        details={"property": prop.name, "length": prop.length},
    )


def _count_gzip(payload: bytes, start: int, end: int) -> Tuple[Optional[int], Optional[Diagnostic]]:
    """Stream a gzip payload counting decompressed bytes without buffering.

    Returns ``(decompressed_size, None)`` on a complete valid stream within
    the cap, or ``(None, diagnostic)`` for a bad/truncated/over-limit stream.
    """
    blob = memoryview(payload)[start:end]
    if len(blob) < 2 or bytes(blob[:2]) != GZIP_MAGIC:
        return None, _diag(
            "itb_bad_gzip",
            f"gzip payload at absolute offset {start} lacks the gzip magic "
            f"1f 8b (got {bytes(blob[:2]).hex() if len(blob) >= 2 else 'short'})",
            offset=start,
            details={"payload_start": start, "payload_end": end, "magic": bytes(blob[:2]).hex()},
        )
    dec = zlib.decompressobj(GZIP_WBITS)
    total = 0
    pos = 0
    try:
        while True:
            tail = dec.unconsumed_tail
            if tail:
                chunk = tail
            else:
                if pos >= len(blob):
                    break
                chunk = blob[pos:pos + GZIP_COUNT_CHUNK]
                pos += len(chunk)
            out = dec.decompress(chunk, 1 << 20)
            total += len(out)
            if total > GZIP_MAX_OUTPUT:
                return None, _diag(
                    "itb_compression_too_large",
                    f"gzip payload at offset {start} decompresses to more than "
                    f"{GZIP_MAX_OUTPUT // (1024 * 1024)} MiB (counted {total} bytes before "
                    "the cap); compressed images are limited to 64 MiB decompressed",
                    offset=start,
                    details={"payload_start": start, "limit": GZIP_MAX_OUTPUT,
                             "decompressed_count": total},
                )
        if not dec.eof:
            return None, _diag(
                "itb_gzip_truncated",
                f"gzip payload at offset {start} is truncated or corrupt: the gzip member "
                "did not end cleanly after all declared bytes were consumed",
                offset=start,
                details={"payload_start": start, "payload_end": end},
            )
    except zlib.error as exc:
        return None, _diag(
            "itb_bad_gzip",
            f"gzip payload at offset {start} could not be decompressed: {exc}",
            offset=start,
            details={"payload_start": start, "payload_end": end, "zlib_error": str(exc)},
        )
    return total, None


def _sha256_range(data: bytes, start: int, end: int) -> bytes:
    h = hashlib.sha256()
    h.update(memoryview(data)[start:end])
    return h.digest()


# ---------------------------------------------------------------------------
# Parsing / validation
# ---------------------------------------------------------------------------


def _classify_role(node: Node) -> Tuple[str, str]:
    type_prop = next((p for p in node.props if p.name == "type"), None)
    tval = _prop_string(type_prop)
    if tval:
        key = tval.lower()
        if key in _ROLE_BY_TYPE:
            return _ROLE_BY_TYPE[key], "type"
        # "kernel" style with extras, e.g. type = "kernel" already handled;
        # flat_dt aliases handled above.
    base = node.name.split("@", 1)[0].lower()
    if base in _ROLE_BY_NAME:
        return _ROLE_BY_NAME[base], "name"
    if tval:
        return ROLE_OTHER, "type"
    return ROLE_OTHER, "none"


def _parse_hash_nodes(data: bytes, image: FitImage, node: Node,
                      diagnostics: List[Diagnostic]) -> None:
    for child in node.children:
        if not child.name.startswith("hash@") and not any(
                p.name == "algo" for p in child.props):
            continue
        algo_prop = next((p for p in child.props if p.name == "algo"), None)
        value_prop = next((p for p in child.props if p.name == "value"), None)
        algo = _prop_string(algo_prop)
        h = FitHash(
            node_path=child.path, node_name=child.name, algo=algo,
            algo_offset=algo_prop.data_offset if algo_prop else None,
            value_offset=value_prop.data_offset if value_prop else None,
            token_offset=(value_prop.token_offset if value_prop else child.begin_offset),
        )
        if algo is None:
            diagnostics.append(_diag(
                "itb_hash_algo_missing",
                f"hash node {child.path} at offset {child.begin_offset} has no 'algo' string",
                offset=child.begin_offset, details={"image": image.node_path},
            ))
            image.hashes.append(h)
            continue
        if algo != "sha256":
            # Non-sha256 hash nodes are outside the required check; record
            # them as unchecked metadata.
            h.checked = False
            image.hashes.append(h)
            continue
        h.checked = True
        if value_prop is None:
            h.code = "itb_hash_value_missing"
            h.reason = f"sha256 hash node {child.path} has no 'value' property"
            diagnostics.append(_diag(h.code, h.reason, offset=child.begin_offset,
                                      details={"image": image.node_path}))
            image.hashes.append(h)
            continue
        if value_prop.length != HASH_SHA256_LEN:
            h.code = "itb_hash_value_length"
            h.reason = (f"sha256 hash in {child.path} has {value_prop.length} value bytes; "
                        f"expected {HASH_SHA256_LEN}")
            diagnostics.append(_diag(h.code, h.reason, offset=value_prop.data_offset,
                                      details={"path": child.path, "length": value_prop.length}))
            image.hashes.append(h)
            continue
        h.stored = bytes(value_prop.value)
        if image.abs_start is None or image.abs_end is None \
                or image.abs_start < 0 or image.abs_end > len(data):
            h.code = "itb_hash_payload_unavailable"
            h.reason = f"cannot verify hash {child.path}: image {image.node_path} payload range is out of bounds"
            diagnostics.append(_diag(h.code, h.reason, offset=value_prop.data_offset))
            image.hashes.append(h)
            continue
        actual = _sha256_range(data, image.abs_start, image.abs_end)
        h.actual = actual
        if actual == h.stored:
            h.ok = True
        else:
            h.code = "itb_hash_mismatch"
            h.reason = (f"sha256 mismatch for image {image.node_path}: hash node {child.path} "
                        f"records {h.stored.hex()} but stored payload [{image.abs_start}, "
                        f"{image.abs_end}) hashes to {actual.hex()}")
            diagnostics.append(_diag(
                "itb_hash_mismatch", h.reason, offset=value_prop.data_offset,
                details={"image": image.node_path, "hash_node": child.path,
                         "expected": h.stored.hex(), "actual": actual.hex(),
                         "payload_range": [image.abs_start, image.abs_end]},
            ))
        image.hashes.append(h)


def parse_itb(data: bytes) -> FitReport:
    """Parse and fully validate an ``.itb`` blob. Never raises on bad input."""
    if not isinstance(data, (bytes, bytearray)):
        data = bytes(data)
    data = bytes(data)
    diagnostics: List[Diagnostic] = []

    doc = parse_document(data)
    # The FIT tree is itself a v17 DTB; surface every container diagnostic.
    diagnostics.extend(doc.diagnostics)

    header = doc.header
    if header is None or header.magic != FDT_MAGIC:
        # Without a usable header we cannot locate the external region.
        return FitReport(data=data, doc=doc, ext_start=0,
                         totalsize=header.totalsize if header else None,
                         images=[], diagnostics=diagnostics)

    totalsize = header.totalsize
    ext_start = align4(totalsize)
    report = FitReport(data=data, doc=doc, ext_start=ext_start,
                       totalsize=totalsize, images=[], diagnostics=diagnostics)

    images_node = doc.node_by_path.get("/images")
    if images_node is None:
        diagnostics.append(_diag(
            "itb_images_missing",
            "FIT tree has no '/images' node; an .itb must describe kernel/fdt/ramdisk images",
            offset=header.off_dt_struct,
        ))
        return report

    # ---- per-image descriptor validation ---------------------------------
    for node in images_node.children:
        role, role_source = _classify_role(node)
        begin = node.begin_offset
        img = FitImage(node_path=node.path, node_name=node.name, role=role,
                       role_source=role_source, begin_offset=begin, ext_start=ext_start)

        off_prop = next((p for p in node.props if p.name == "data-offset"), None)
        size_prop = next((p for p in node.props if p.name == "data-size"), None)
        comp_prop = next((p for p in node.props if p.name == "compression"), None)
        load_prop = next((p for p in node.props if p.name == "load"), None)
        entry_prop = next((p for p in node.props if p.name == "entry"), None)

        if off_prop is None:
            diagnostics.append(_diag(
                "itb_data_offset_missing",
                f"image {node.path} at offset {begin} has no 'data-offset' property; "
                "this service validates the external-data layout convention",
                offset=begin, details={"image": node.path}))
        else:
            img.data_offset_value_offset = off_prop.data_offset
            value, cells, err = _decode_cell_int(off_prop)
            if err is not None:
                diagnostics.append(err)
            else:
                img.data_offset = value
                img.data_offset_cells = cells
                if value % ITB_EXT_ALIGN != 0:
                    diagnostics.append(_diag(
                        "itb_data_offset_alignment",
                        f"image {node.path} 'data-offset'={value} (file offset of value "
                        f"{off_prop.data_offset}) is not 4-byte aligned",
                        offset=off_prop.data_offset,
                        details={"image": node.path, "data_offset": value,
                                 "alignment": ITB_EXT_ALIGN}))

        if size_prop is None:
            diagnostics.append(_diag(
                "itb_data_size_missing",
                f"image {node.path} at offset {begin} has no positive 'data-size'",
                offset=begin, details={"image": node.path}))
        else:
            img.data_size_value_offset = size_prop.data_offset
            value, cells, err = _decode_cell_int(size_prop)
            if err is not None:
                diagnostics.append(err)
            else:
                img.data_size = value
                img.data_size_cells = cells
                if value is None or value <= 0:
                    diagnostics.append(_diag(
                        "itb_data_size_non_positive",
                        f"image {node.path} 'data-size' must be a positive integer, got {value}",
                        offset=size_prop.data_offset, details={"image": node.path, "data_size": value}))

        comp = _prop_string(comp_prop)
        img.compression_value_offset = comp_prop.data_offset if comp_prop else None
        if comp is None or comp == "":
            img.compression = "none"
        else:
            img.compression = comp.lower()
            if img.compression not in ("none", "gzip"):
                diagnostics.append(_diag(
                    "itb_unsupported_compression",
                    f"image {node.path} uses compression={comp!r}; only 'none' and 'gzip' "
                    "are accepted (gzip output capped at 64 MiB)",
                    offset=img.compression_value_offset,
                    details={"image": node.path, "compression": comp}))

        if role == ROLE_FDT and img.compression == "gzip":
            diagnostics.append(_diag(
                "itb_fdt_compressed",
                f"the fdt image {node.path} must be uncompressed (compression='none' or absent), "
                f"got compression={img.compression!r}; the slot-derived .dtb is substituted raw",
                offset=img.compression_value_offset or begin,
                details={"image": node.path, "compression": img.compression}))

        if load_prop is None:
            diagnostics.append(_diag(
                "itb_load_missing",
                f"image {node.path} at offset {begin} has no 'load' address property "
                "(1 u32 cell or 2 u32 cells)",
                offset=begin, details={"image": node.path}))
        else:
            img.load_value_offset = load_prop.data_offset
            value, cells, err = _decode_cell_int(load_prop)
            if err is not None:
                diagnostics.append(err)
            else:
                img.load = value
                img.load_cells = cells
                width_limit = 1 << (32 * cells)
                if value >= width_limit:
                    diagnostics.append(_diag(
                        "itb_load_overflow",
                        f"image {node.path} 'load'=0x{value:x} does not fit {cells} address cell(s) "
                        f"(limit 0x{width_limit:x})",
                        offset=load_prop.data_offset,
                        details={"image": node.path, "load": value, "cells": cells}))

        if entry_prop is not None:
            ev, ec, _ = _decode_cell_int(entry_prop)
            img.entry = ev

        # ---- absolute payload range --------------------------------------
        if img.data_offset is not None and img.data_size is not None and img.data_size > 0:
            try:
                abs_start = ext_start + img.data_offset
                abs_end = abs_start + img.data_size
            except OverflowError:
                abs_start, abs_end = None, None
            img.abs_start = abs_start
            img.abs_end = abs_end
            img.stored_size = img.data_size
            if abs_start is not None and (abs_start < 0 or abs_end is None or abs_end > len(data)):
                missing = (abs_end - len(data)) if abs_end is not None else None
                code = "itb_payload_truncated" if (missing is not None and missing > 0
                                                   and abs_start <= len(data)) else "itb_data_out_of_bounds"
                diagnostics.append(_diag(
                    code,
                    f"image {node.path} external payload range [{abs_start}, {abs_end}) "
                    f"(ext_start={ext_start} + data-offset={img.data_offset}, size={img.data_size}) "
                    f"is outside the .itb file [0, {len(data)})"
                    + (f"; {missing} tail byte(s) missing" if missing else ""),
                    offset=min(abs_end if abs_end is not None else len(data), len(data)),
                    details={"image": node.path, "abs_start": abs_start, "abs_end": abs_end,
                             "file_size": len(data), "ext_start": ext_start,
                             "data_offset": img.data_offset, "data_size": img.data_size,
                             "missing": missing},
                ))
            elif abs_start is not None and abs_start >= len(data):
                diagnostics.append(_diag(
                    "itb_data_out_of_bounds",
                    f"image {node.path} payload start {abs_start} is at/after file end {len(data)}",
                    offset=len(data), details={"image": node.path, "abs_start": abs_start}))

            # ---- compression analysis (bounded, no whole decompression) ---
            if img.compression == "gzip" and img.abs_start is not None and img.abs_end is not None \
                    and img.abs_end <= len(data):
                size, gerr = _count_gzip(data, img.abs_start, img.abs_end)
                if gerr is not None:
                    img.gzip_ok = False
                    diagnostics.append(gerr)
                else:
                    img.decompressed_size = size
                    img.effective_size = size
            elif img.compression == "none":
                img.effective_size = img.data_size

        # ---- hashes --------------------------------------------------------
        _parse_hash_nodes(data, img, node, diagnostics)
        report.images.append(img)

    # ---- role presence / multiplicity -------------------------------------
    by_role: Dict[str, List[FitImage]] = {}
    for im in report.images:
        by_role.setdefault(im.role, []).append(im)
    for required in (ROLE_KERNEL, ROLE_FDT):
        users = by_role.get(required, [])
        if not users:
            diagnostics.append(_diag(
                f"itb_{required}_missing",
                f"/images must contain a {required} image (node named '{required}'/'{required}@*' "
                f"or type=\"{('kernel' if required == 'kernel' else 'flat_dt')}\")",
                offset=images_node.begin_offset,
                details={"required_role": required},
            ))
        elif len(users) > 1:
            diagnostics.append(_diag(
                "itb_image_role_duplicate",
                f"more than one /images child is classified as role '{required}': "
                + ", ".join(im.node_path for im in users),
                offset=users[1].begin_offset,
                details={"role": required, "paths": [im.node_path for im in users]},
            ))

    # ---- pairwise external-range overlap ----------------------------------
    ranged = [im for im in report.images
              if im.abs_start is not None and im.abs_end is not None
              and im.abs_end <= len(data) and im.data_size is not None and im.data_size > 0]
    for i in range(len(ranged)):
        for j in range(i + 1, len(ranged)):
            a, b = ranged[i], ranged[j]
            lo = max(a.abs_start, b.abs_start)
            hi = min(a.abs_end, b.abs_end)
            if lo < hi:
                diagnostics.append(_diag(
                    "itb_region_overlap",
                    f"external payload ranges overlap at file offsets [{lo}, {hi}): "
                    f"{a.node_path} [{a.abs_start}, {a.abs_end}) vs "
                    f"{b.node_path} [{b.abs_start}, {b.abs_end})",
                    offset=lo,
                    details={"overlap": [lo, hi],
                             "images": {
                                 a.node_path: [a.abs_start, a.abs_end],
                                 b.node_path: [b.abs_start, b.abs_end]}},
                ))

    return report


# ---------------------------------------------------------------------------
# Synthesis: substitute the slot-derived fdt and relayout the external area
# ---------------------------------------------------------------------------


def _encode_like_original(original: Prop, value: int) -> bytes:
    if original.length == 8:
        return be_u64(value)
    return be_u32(value)


def synthesize_itb(report: FitReport, fdt_payload: bytes) -> bytes:
    """Build a new ``.itb`` with the ``fdt`` image replaced by ``fdt_payload``.

    The FIT tree is rewritten through the byte-preserving DTB exporter for
    same-width property updates; the external region is reassembled in the
    original offset order with 4-byte aligned placement.  Kernel/ramdisk
    payload bytes are copied from the stored package unchanged.
    """
    from .dtbformat import Change, render_derived  # local import: keep module light

    data = report.data
    fdt_img = report.image(ROLE_FDT)
    if fdt_img is None:
        raise ValueError("cannot synthesize ITB: package has no fdt image")
    fdt_node = report.doc.node_by_path.get(fdt_img.node_path)
    if fdt_node is None:
        raise ValueError(f"fdt image node {fdt_img.node_path} missing from parsed FIT tree")

    # Layout order follows the original external offsets.
    layout = sorted(
        (im for im in report.images if im.data_offset is not None
         and im.data_size is not None and im.abs_start is not None),
        key=lambda im: (im.data_offset, im.node_path),
    )

    new_offsets: Dict[str, int] = {}
    region = bytearray()
    payloads: Dict[str, bytes] = {}
    for im in layout:
        while len(region) % ITB_EXT_ALIGN != 0:
            region.append(0)
        new_off = len(region)
        new_offsets[im.node_path] = new_off
        if im.role == ROLE_FDT:
            payload = bytes(fdt_payload)
        else:
            payload = bytes(memoryview(data)[im.abs_start:im.abs_end])  # original payload
        payloads[im.node_path] = payload
        region += payload

    # Build the FIT-tree property changes.
    changes: Dict[Tuple[str, str], Change] = {}
    for im in layout:
        node = report.doc.node_by_path.get(im.node_path)
        if node is None:
            continue
        off_prop = next((p for p in node.props if p.name == "data-offset"), None)
        size_prop = next((p for p in node.props if p.name == "data-size"), None)
        if off_prop is not None:
            changes[(im.node_path, "data-offset")] = Change(
                _encode_like_original(off_prop, new_offsets[im.node_path]), True)
        if size_prop is not None:
            new_size = len(payloads[im.node_path])
            changes[(im.node_path, "data-size")] = Change(
                _encode_like_original(size_prop, new_size), True)
        if im.role == ROLE_FDT:
            for h in im.hashes:
                if h.algo == "sha256" and h.value_offset is not None:
                    hnode = report.doc.node_by_path.get(h.node_path)
                    vprop = next((p for p in hnode.props if p.name == "value"), None) if hnode else None
                    if vprop is not None:
                        changes[(h.node_path, "value")] = Change(
                            hashlib.sha256(fdt_payload).digest(), True)

    fit_blob = render_derived(report.doc, changes)
    ext_start = align4(len(fit_blob))
    out = bytearray()
    out += fit_blob
    if len(out) < ext_start:
        out += b"\x00" * (ext_start - len(out))
    out += region
    return bytes(out)


def synthesize_and_verify(report: FitReport, fdt_payload: bytes) -> Tuple[bytes, FitReport]:
    """Synthesize and immediately re-parse/verify the result."""
    out = synthesize_itb(report, fdt_payload)
    new_report = parse_itb(out)
    return out, new_report

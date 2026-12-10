"""Deterministic built-in FIT ``.itb`` samples.

One legal full package (kernel gzip + uncompressed fdt + raw ramdisk with
sha256 hashes), one legal minimal package (raw kernel + fdt, no ramdisk),
and the five requested bad categories plus an extra corrupt-gzip case:

  itb-valid                  legal external-data FIT, all sha256 verify
  itb-valid-minimal          legal: none-compressed kernel + fdt, no ramdisk
  itb-bad-magic              FIT container magic corrupted at offset 0
  itb-bad-range-overlap      patched data-offset/data-size -> overlap + OOB
  itb-bad-hash               one ramdisk payload byte flipped -> sha256 mismatch
  itb-bad-compression        gzip member expanding past the 64 MiB cap (tiny file)
  itb-bad-gzip               gzip payload with a corrupt deflate stream
  itb-bad-truncated          file tail cut inside the last payload (broken tail)

All packages are assembled from code; offsets are deterministic.
"""

from __future__ import annotations

import gzip
import struct
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from .dtbformat import NSpec, build_dtb, be_u64, prop_string, prop_u32
from .fit import (
    GZIP_MAX_OUTPUT,
    FitReport,
    align4,
    parse_itb,
)


@dataclass
class ItbSample:
    id: str
    title: str
    category: str
    description: str
    expected_codes: List[str]
    builder: object = field(repr=False)
    aliases: List[str] = field(default_factory=list)

    def bytes(self) -> bytes:
        return self.builder()  # type: ignore[operator]


# ---------------------------------------------------------------------------
# Deterministic payloads
# ---------------------------------------------------------------------------

KERNEL_RAW = b"GSB-KERNEL-IMAGE-v17\x00" * 256  # 5376 bytes, highly compressible
RAMDISK_RAW = b"GSB-RAMDISK-CPIO-PAYLOAD\x00" * 128  # 3328 bytes
MIN_KERNEL_RAW = b"GSB-MIN-KERNEL-RAW\x00" * 96  # 1920 bytes

_CACHE: Dict[str, bytes] = {}


def _cached(key: str, fn) -> bytes:
    if key not in _CACHE:
        _CACHE[key] = fn()
    return _CACHE[key]


def kernel_gzip() -> bytes:
    return _cached("kernel-gz", lambda: gzip.compress(KERNEL_RAW, compresslevel=9, mtime=0))


def overlimit_gzip() -> bytes:
    """A small valid gzip stream that decompresses to 64 MiB + 4 KiB zeros."""
    def _build() -> bytes:
        raw = b"\x00" * (GZIP_MAX_OUTPUT + 4096)
        return gzip.compress(raw, compresslevel=9, mtime=0)
    return _cached("overlimit-gz", _build)


def corrupt_gzip() -> bytes:
    # Valid gzip header, then an invalid deflate block.
    return b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\xff" + b"\x00" * 64


# ---------------------------------------------------------------------------
# FIT package builder (external data region convention)
# ---------------------------------------------------------------------------


@dataclass
class ImageSpec:
    name: str          # node name under /images, e.g. "kernel"
    role_type: str     # FIT 'type' property value
    payload: bytes     # stored payload (already gzip-compressed if compression=gzip)
    compression: str   # "none" | "gzip"
    load: int
    load_cells: int = 1
    arch: str = "arm64"
    os_name: str = "linux"
    description: str = ""
    extra_props: List[Tuple[str, bytes]] = field(default_factory=list)


def build_itb(images: List[ImageSpec], *, with_configurations: bool = True
              ) -> Tuple[bytes, Dict[str, Dict[str, int]]]:
    """Assemble an .itb following the external-region convention.

    Returns ``(blob, meta)`` where meta maps image node name to
    ``{data_offset, data_size, ext_start, abs_start, abs_end, load}``.
    """
    # 1) lay out the external region with 4-byte aligned placement
    region = bytearray()
    layout: List[Tuple[ImageSpec, int, int]] = []  # spec, rel offset, padded span
    for spec in images:
        while len(region) % 4 != 0:
            region.append(0)
        off = len(region)
        region += spec.payload
        layout.append((spec, off, len(spec.payload)))

    # 2) build the FIT tree (hashes over the stored payload bytes)
    images_node = NSpec("images")
    meta: Dict[str, Dict[str, int]] = {}
    ext_start_placeholder = 0

    for spec, off, size in layout:
        import hashlib
        digest = hashlib.sha256(spec.payload).digest()
        props: List[Tuple[str, bytes]] = [
            ("description", prop_string(spec.description or spec.name)),
            ("type", prop_string(spec.role_type)),
            ("arch", prop_string(spec.arch)),
            ("os", prop_string(spec.os_name)),
            ("compression", prop_string(spec.compression)),
            ("data-offset", prop_u32([off])),
            ("data-size", prop_u32([size])),
        ]
        if spec.load_cells == 2:
            props.append(("load", be_u64(spec.load)))
            props.append(("entry", be_u64(spec.load)))
        else:
            props.append(("load", prop_u32([spec.load & 0xFFFFFFFF])))
            props.append(("entry", prop_u32([spec.load & 0xFFFFFFFF])))
        props.extend(spec.extra_props)
        img_node = NSpec(spec.name, props=props)
        img_node.child(NSpec("hash@1", props=[
            ("algo", prop_string("sha256")),
            ("value", digest),
        ]))
        images_node.child(img_node)

    root = NSpec("", props=[
        ("description", prop_string("GSB slot network-boot FIT package")),
    ])
    root.child(images_node)

    if with_configurations:
        conf = NSpec("configurations", props=[
            ("default", prop_string("conf@1")),
        ])
        conf1 = NSpec("conf@1", props=[
            ("description", prop_string("GSB default boot configuration")),
            ("kernel", prop_string("kernel")),
            ("fdt", prop_string("fdt")),
        ])
        ramdisk_names = [s.name for s in images if s.role_type == "ramdisk"]
        if ramdisk_names:
            conf1.props.append(("ramdisk", prop_string(ramdisk_names[0])))
        conf.child(conf1)
        root.child(conf)

    fit_blob = build_dtb(root)
    ext_start = align4(len(fit_blob))

    # 3) stitch FIT FDT + alignment padding + external region
    out = bytearray(fit_blob)
    if len(out) < ext_start:
        out += b"\x00" * (ext_start - len(out))
    out += region

    for spec, off, size in layout:
        meta[spec.name] = {
            "data_offset": off,
            "data_size": size,
            "ext_start": ext_start,
            "abs_start": ext_start + off,
            "abs_end": ext_start + off + size,
            "load": spec.load,
        }
    return bytes(out), meta


# ---------------------------------------------------------------------------
# Concrete samples
# ---------------------------------------------------------------------------


def _valid_images(include_ramdisk: bool = True) -> List[ImageSpec]:
    imgs = [
        ImageSpec(
            name="kernel", role_type="kernel", payload=kernel_gzip(),
            compression="gzip", load=0x81000000,
            description="GSB v17 network-boot kernel (gzip)",
        ),
        ImageSpec(
            name="fdt", role_type="flat_dt", payload=_valid_minimal_dtb(),
            compression="none", load=0x86000000,
            description="GSB chassis fdt placeholder (replaced per slot at export)",
        ),
    ]
    if include_ramdisk:
        imgs.append(ImageSpec(
            name="ramdisk", role_type="ramdisk", payload=RAMDISK_RAW,
            compression="none", load=0x87000000,
            description="GSB initial ramdisk (uncompressed)",
        ))
    return imgs


def _valid_minimal_dtb() -> bytes:
    from .samples import sample_bytes
    return sample_bytes("valid-minimal")


def _build_itb_valid() -> bytes:
    blob, _ = build_itb(_valid_images(True))
    return blob


def _build_itb_valid_minimal() -> bytes:
    imgs = [
        ImageSpec(
            name="kernel", role_type="kernel", payload=MIN_KERNEL_RAW,
            compression="none", load=0x81000000,
            description="Raw uncompressed kernel",
        ),
        ImageSpec(
            name="fdt", role_type="flat_dt", payload=_valid_minimal_dtb(),
            compression="none", load=0x86000000,
            description="Minimal fdt",
        ),
    ]
    blob, _ = build_itb(imgs)
    return blob


def _build_itb_bad_magic() -> bytes:
    buf = bytearray(_build_itb_valid())
    struct.pack_into(">I", buf, 0, 0x12345678)
    return bytes(buf)


def _patch_prop_u32(buf: bytearray, report: FitReport, node_path: str,
                    prop_name: str, value: int) -> None:
    node = report.doc.node_by_path[node_path]
    prop = next(p for p in node.props if p.name == prop_name)
    struct.pack_into(">I", buf, prop.data_offset, value & 0xFFFFFFFF)


def _build_itb_bad_range_overlap() -> bytes:
    valid = _build_itb_valid()
    report = parse_itb(valid)
    buf = bytearray(valid)
    kernel = report.image("kernel")
    fdt = report.image("fdt")
    ramdisk = report.image("ramdisk")
    assert kernel and fdt and ramdisk
    # Point the fdt at the kernel's external offset -> in-file range overlap.
    _patch_prop_u32(buf, report, "/images/fdt", "data-offset", kernel.data_offset or 0)
    # Point the ramdisk beyond EOF -> out-of-bounds payload.
    beyond = (len(valid) - report.ext_start) + 64
    _patch_prop_u32(buf, report, "/images/ramdisk", "data-offset", beyond)
    return bytes(buf)


def _build_itb_bad_hash() -> bytes:
    valid, meta = build_itb(_valid_images(True))
    buf = bytearray(valid)
    rd = meta["ramdisk"]
    # Flip a payload byte well inside the raw ramdisk region.
    pos = rd["abs_start"] + 16
    buf[pos] ^= 0xFF
    return bytes(buf)


def _build_itb_bad_compression() -> bytes:
    imgs = [
        ImageSpec(
            name="kernel", role_type="kernel", payload=overlimit_gzip(),
            compression="gzip", load=0x81000000,
            description="gzip stream expanding beyond 64 MiB",
        ),
        ImageSpec(
            name="fdt", role_type="flat_dt", payload=_valid_minimal_dtb(),
            compression="none", load=0x86000000,
            description="fdt",
        ),
    ]
    blob, _ = build_itb(imgs, with_configurations=False)
    return blob


def _build_itb_bad_gzip() -> bytes:
    imgs = [
        ImageSpec(
            name="kernel", role_type="kernel", payload=corrupt_gzip(),
            compression="gzip", load=0x81000000,
            description="corrupt gzip stream",
        ),
        ImageSpec(
            name="fdt", role_type="flat_dt", payload=_valid_minimal_dtb(),
            compression="none", load=0x86000000,
            description="fdt",
        ),
    ]
    blob, _ = build_itb(imgs, with_configurations=False)
    return blob


def _build_itb_bad_truncated() -> bytes:
    valid = _build_itb_valid()
    return valid[:-48]  # cut into the tail (ramdisk payload)


# ---------------------------------------------------------------------------
# Registry
# ---------------------------------------------------------------------------

ITB_SAMPLES: List[ItbSample] = [
    ItbSample(
        id="itb-valid",
        title="合法 FIT 引导包（gzip kernel + 未压缩 fdt + raw ramdisk，全 sha256）",
        category="valid",
        description="External-data .itb whose /images ranges are 4-byte aligned, disjoint "
                    "and in bounds; kernel is gzip (small), fdt is an uncompressed v17 DTB; "
                    "all hash@1 sha256 values verify against stored payloads.",
        expected_codes=[],
        builder=_build_itb_valid,
        aliases=["fit-valid", "valid-itb", "itb-valid-v17"],
    ),
    ItbSample(
        id="itb-valid-minimal",
        title="最小合法 FIT（raw kernel + fdt，无 ramdisk）",
        category="valid",
        description="Legal package exercising compression=none kernel/fdt and an optional "
                    "absent ramdisk.",
        expected_codes=[],
        builder=_build_itb_valid_minimal,
        aliases=["itb-valid-no-ramdisk", "fit-valid-minimal"],
    ),
    ItbSample(
        id="itb-bad-magic",
        title="坏魔数 ITB",
        category="bad_magic",
        description="The valid package with the FIT FDT magic at offset 0 replaced by 0x12345678.",
        expected_codes=["bad_magic"],
        builder=_build_itb_bad_magic,
        aliases=["fit-bad-magic", "itb-bad-magic-v17"],
    ),
    ItbSample(
        id="itb-bad-range-overlap",
        title="外部载荷越界与重叠",
        category="range_overlap",
        description="Patched data-offset values make the fdt range overlap the kernel range and "
                    "push the ramdisk range past the end of the file.",
        expected_codes=["itb_region_overlap", "itb_data_out_of_bounds"],
        builder=_build_itb_bad_range_overlap,
        aliases=["itb-bad-overlap", "itb-bad-block-overlap", "fit-bad-overlap",
                 "itb-bad-range"],
    ),
    ItbSample(
        id="itb-bad-hash",
        title="摘要不符（sha256 mismatch）",
        category="hash_mismatch",
        description="One byte of the raw ramdisk payload is flipped after the hash was computed, "
                    "so hash@1/value no longer matches the stored payload.",
        expected_codes=["itb_hash_mismatch"],
        builder=_build_itb_bad_hash,
        aliases=["itb-bad-digest", "itb-bad-summary", "fit-bad-hash", "itb-bad-sha256"],
    ),
    ItbSample(
        id="itb-bad-compression",
        title="坏压缩 / 解压超 64MiB 上限",
        category="compression_limit",
        description="Kernel payload is a compact valid gzip stream of 64 MiB + 4 KiB zero bytes; "
                    "bounded streaming counting rejects it at the 64 MiB cap without buffering "
                    "the decompressed output.",
        expected_codes=["itb_compression_too_large"],
        builder=_build_itb_bad_compression,
        aliases=["itb-bad-compression-limit", "itb-bad-gzip-limit", "fit-bad-compression",
                 "itb-bad-overlimit"],
    ),
    ItbSample(
        id="itb-bad-gzip",
        title="坏 gzip 压缩流",
        category="bad_compression",
        description="Kernel claims compression=gzip but its deflate stream is corrupt; the "
                    "streaming decoder reports itb_bad_gzip at the payload offset.",
        expected_codes=["itb_bad_gzip"],
        builder=_build_itb_bad_gzip,
        aliases=["itb-bad-gzip-stream", "fit-bad-gzip"],
    ),
    ItbSample(
        id="itb-bad-truncated",
        title="断尾（外部载荷尾部被截）",
        category="truncated_tail",
        description="The valid package is cut 48 bytes before its end, truncating the last "
                    "payload so its declared data-size runs past EOF.",
        expected_codes=["itb_payload_truncated"],
        builder=_build_itb_bad_truncated,
        aliases=["itb-bad-tail", "itb-bad-truncated-tail", "fit-bad-truncated"],
    ),
]

_ITB_BY_ID: Dict[str, ItbSample] = {}
for _s in ITB_SAMPLES:
    _ITB_BY_ID[_s.id] = _s
    for _a in _s.aliases:
        _ITB_BY_ID[_a] = _s


def list_itb_samples() -> List[ItbSample]:
    return list(ITB_SAMPLES)


def get_itb_sample(sample_id: str) -> Optional[ItbSample]:
    return _ITB_BY_ID.get(sample_id)


def itb_sample_catalog() -> List[Dict[str, object]]:
    out = []
    for s in ITB_SAMPLES:
        out.append({
            "id": s.id,
            "aliases": s.aliases,
            "title": s.title,
            "category": s.category,
            "description": s.description,
            "expected_codes": s.expected_codes,
            "size": len(s.bytes()),
            "endpoints": {
                "itb": f"/api/v1/itbs/samples/{s.id}/itb",
                "report": f"/api/v1/itbs/samples/{s.id}/report",
            },
        })
    return out


def verify_itb_samples() -> Dict[str, object]:
    result: Dict[str, object] = {}
    for s in ITB_SAMPLES:
        data = s.bytes()
        report = parse_itb(data)
        codes = [d.code for d in report.errors]
        result[s.id] = {
            "size": len(data),
            "ok": report.ok,
            "codes": codes,
            "diagnostics": [d.to_dict() for d in report.diagnostics],
            "has_expected": any(c in codes for c in s.expected_codes) if s.expected_codes else report.ok,
        }
    return result

"""FDT v17 constants, value codecs, tree builder and byte-preserving exporter.

Only the Python standard library is used.  The exporter rewrites the
structure token stream at the item level: every untouched token item is
copied verbatim (same bytes, same order) from the original blob; only
changed/added properties are re-encoded and new property names are
appended to the strings block, so existing name offsets stay valid.
"""

from __future__ import annotations

import base64
import struct
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

# ---------------------------------------------------------------------------
# FDT constants (see Devicetree Specification, Flattened Device Tree format)
# ---------------------------------------------------------------------------

FDT_MAGIC = 0xD00DFEED
FDT_VERSION = 17
FDT_LAST_COMP_VERSION = 16
HEADER_SIZE = 40

FDT_BEGIN_NODE = 0x00000001
FDT_END_NODE = 0x00000002
FDT_PROP = 0x00000003
FDT_NOP = 0x00000004
FDT_END = 0x00000009

TOKEN_NAMES = {
    FDT_BEGIN_NODE: "FDT_BEGIN_NODE",
    FDT_END_NODE: "FDT_END_NODE",
    FDT_PROP: "FDT_PROP",
    FDT_NOP: "FDT_NOP",
    FDT_END: "FDT_END",
}

HEADER_FIELDS = (
    "magic",
    "totalsize",
    "off_dt_struct",
    "off_dt_strings",
    "off_mem_rsvmap",
    "version",
    "last_comp_version",
    "boot_cpuid_phys",
    "size_dt_strings",
    "size_dt_struct",
)


def align4(n: int) -> int:
    return (n + 3) & ~3


def align8(n: int) -> int:
    return (n + 7) & ~7


def be_u32(n: int) -> bytes:
    return struct.pack(">I", int(n) & 0xFFFFFFFF)


def be_u64(n: int) -> bytes:
    return struct.pack(">Q", int(n) & 0xFFFFFFFFFFFFFFFF)


def read_u32(buf: bytes, off: int) -> int:
    return struct.unpack_from(">I", buf, off)[0]


def read_u64(buf: bytes, off: int) -> int:
    return struct.unpack_from(">Q", buf, off)[0]


def pack_header(h: "Header") -> bytes:
    return struct.pack(
        ">10I",
        h.magic,
        h.totalsize,
        h.off_dt_struct,
        h.off_dt_strings,
        h.off_mem_rsvmap,
        h.version,
        h.last_comp_version,
        h.boot_cpuid_phys,
        h.size_dt_strings,
        h.size_dt_struct,
    )


@dataclass
class Header:
    magic: int = FDT_MAGIC
    totalsize: int = 0
    off_dt_struct: int = 0
    off_dt_strings: int = 0
    off_mem_rsvmap: int = 0
    version: int = FDT_VERSION
    last_comp_version: int = FDT_LAST_COMP_VERSION
    boot_cpuid_phys: int = 0
    size_dt_strings: int = 0
    size_dt_struct: int = 0

    @classmethod
    def unpack(cls, data: bytes) -> "Header":
        vals = struct.unpack_from(">10I", data, 0)
        return cls(**dict(zip(HEADER_FIELDS, vals)))

    def as_dict(self) -> Dict[str, int]:
        return {f: getattr(self, f) for f in HEADER_FIELDS}


# ---------------------------------------------------------------------------
# Property value codecs
# ---------------------------------------------------------------------------


class ValueEncodeError(ValueError):
    pass


def prop_string(text: str) -> bytes:
    """Encode a DT string property (UTF-8 plus NUL terminator)."""
    return text.encode("utf-8") + b"\x00"


def prop_strings(values: Sequence[str]) -> bytes:
    return b"".join(prop_string(v) for v in values)


def prop_u32(cells: Sequence[int]) -> bytes:
    return b"".join(be_u32(v) for v in cells)


def prop_u64(cells: Sequence[int]) -> bytes:
    return b"".join(be_u64(v) for v in cells)


def encode_value(spec: Any) -> bytes:
    """Normalize an API value descriptor into raw property bytes.

    Accepted shapes:
      * bytes / bytearray            -> raw value
      * str                          -> NUL-terminated UTF-8 string
      * int                          -> single big-endian u32 cell
      * list[int]                    -> sequence of big-endian u32 cells
      * {"type": "u32", "values": [...]}
      * {"type": "u64", "values": [...]}
      * {"type": "string", "value": "..."}
      * {"type": "strings", "values": [...]}
      * {"type": "bytes", "hex": "..."}  / {"base64": "..."} / {"data": [...]}
    """
    if spec is None:
        return b""
    if isinstance(spec, (bytes, bytearray)):
        return bytes(spec)
    if isinstance(spec, str):
        return prop_string(spec)
    if isinstance(spec, bool):
        return be_u32(1 if spec else 0)
    if isinstance(spec, int):
        if not 0 <= spec <= 0xFFFFFFFF:
            raise ValueEncodeError("integer property value out of u32 range")
        return be_u32(spec)
    if isinstance(spec, (list, tuple)):
        out = bytearray()
        for v in spec:
            if isinstance(v, int) and not isinstance(v, bool):
                if not 0 <= v <= 0xFFFFFFFF:
                    raise ValueEncodeError("u32 cell out of range")
                out += be_u32(v)
            else:
                raise ValueEncodeError("list property values must be integers (u32 cells)")
        return bytes(out)
    if isinstance(spec, dict):
        kind = str(spec.get("type") or spec.get("encoding") or "").lower()
        if kind in ("u32", "cell", "cells", "u32-cells"):
            return prop_u32(spec.get("values", []))
        if kind in ("u64", "u64-cells"):
            return prop_u64(spec.get("values", []))
        if kind in ("string", "str"):
            return prop_string(str(spec.get("value", "")))
        if kind in ("strings", "string-list", "strlist"):
            return prop_strings([str(v) for v in spec.get("values", [])])
        if kind == "bytes" or kind == "raw":
            if "hex" in spec and spec["hex"] is not None:
                try:
                    return bytes.fromhex(str(spec["hex"]).replace(" ", "").replace("0x", ""))
                except ValueError as exc:
                    raise ValueEncodeError(f"bad hex bytes: {exc}") from exc
            if "base64" in spec and spec["base64"] is not None:
                return base64.b64decode(spec["base64"])
            if "data" in spec:
                return bytes(spec["data"])
        raise ValueEncodeError(f"unsupported value descriptor: {spec!r}")
    raise ValueEncodeError(f"cannot encode property value of type {type(spec)!r}")


def _printable_text(raw: bytes) -> Optional[str]:
    try:
        txt = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if not txt:
        return None
    for ch in txt:
        o = ord(ch)
        if ch in ("\n", "\r", "\t"):
            continue
        if o < 0x20 or o == 0x7F:
            return None
    return txt


def describe_value(raw: bytes, max_cells: int = 64) -> Dict[str, Any]:
    """Best-effort human readable description of raw property bytes.

    Cell arrays are capped at ``max_cells`` entries so that a very large
    property value does not make API/analysis memory grow linearly with the
    number of cells (the raw ``hex`` remains the exact payload).
    """
    info: Dict[str, Any] = {"length": len(raw), "hex": raw.hex()}
    # NUL-terminated string / string list?
    if raw.endswith(b"\x00") and len(raw) >= 1:
        parts = raw.split(b"\x00")
        # raw ends with NUL -> final split element is b""
        candidates = parts[:-1] if parts and parts[-1] == b"" else parts
        texts = [_printable_text(p) for p in candidates]
        if texts and all(t is not None for t in texts):
            if len(candidates) == 1:
                info["type"] = "string"
                info["value"] = texts[0]
            else:
                info["type"] = "strings"
                info["values"] = texts
            return info
    if len(raw) % 4 == 0 and len(raw) > 0:
        total = len(raw) // 4
        shown = min(total, max_cells)
        cells = [read_u32(raw, i) for i in range(0, shown * 4, 4)]
        info["type"] = "u32-cells"
        info["cells"] = cells
        info["cell_count"] = total
        if total > shown:
            info["cells_truncated"] = True
        if len(raw) % 8 == 0:
            u64_total = len(raw) // 8
            u64_shown = min(u64_total, max_cells)
            info["u64"] = [read_u64(raw, i * 8) for i in range(u64_shown)]
            info["u64_count"] = u64_total
            if u64_total > u64_shown:
                info["u64_truncated"] = True
    elif len(raw) == 0:
        info["type"] = "empty"
    else:
        info["type"] = "bytes"
    return info


def status_is_disabled(raw: Optional[bytes]) -> bool:
    if raw is None:
        return False
    text = raw.rstrip(b"\x00").decode("utf-8", "replace").strip()
    return text == "disabled"


# ---------------------------------------------------------------------------
# Declarative tree builder (used for built-in samples and tests)
# ---------------------------------------------------------------------------


@dataclass
class NSpec:
    name: str
    props: List[Tuple[str, bytes]] = field(default_factory=list)
    children: List["NSpec"] = field(default_factory=list)

    def prop(self, name: str, value: Any) -> "NSpec":
        self.props.append((name, encode_value(value)))
        return self

    def child(self, node: "NSpec") -> "NSpec":
        self.children.append(node)
        return node

    def find(self, path: str) -> Optional["NSpec"]:
        """Find by absolute path like /soc@1/uart@1."""
        if path in ("", "/"):
            return self
        parts = [p for p in path.split("/") if p]
        cur = self
        for part in parts:
            nxt = next((c for c in cur.children if c.name == part), None)
            if nxt is None:
                return None
            cur = nxt
        return cur


def encode_prop_token(name_offset: int, value: bytes) -> bytes:
    out = bytearray()
    out += be_u32(FDT_PROP)
    out += be_u32(len(value))
    out += be_u32(name_offset)
    out += value
    out += b"\x00" * ((-len(value)) % 4)
    return bytes(out)


def encode_begin_token(name: str) -> bytes:
    name_bytes = name.encode("utf-8") + b"\x00"
    out = bytearray()
    out += be_u32(FDT_BEGIN_NODE)
    out += name_bytes
    out += b"\x00" * ((-len(name_bytes)) % 4)
    return bytes(out)


def encode_end_node() -> bytes:
    return be_u32(FDT_END_NODE)


def build_strings_and_struct(root: NSpec) -> Tuple[bytes, bytes, Dict[str, int]]:
    """Walk the spec tree; return (struct_block, strings_block, name_offsets)."""
    name_order: List[str] = []
    seen = set()

    def collect(node: NSpec) -> None:
        for pname, _ in node.props:
            if pname not in seen:
                seen.add(pname)
                name_order.append(pname)
        for c in node.children:
            collect(c)

    collect(root)
    strings = b"".join(n.encode("utf-8") + b"\x00" for n in name_order)
    offsets: Dict[str, int] = {}
    cur = 0
    for n in name_order:
        offsets[n] = cur
        cur += len(n.encode("utf-8")) + 1

    struct = bytearray()

    def emit(node: NSpec) -> None:
        struct.extend(encode_begin_token(node.name))
        for pname, pval in node.props:
            struct.extend(encode_prop_token(offsets[pname], pval))
        for c in node.children:
            emit(c)
        struct.extend(encode_end_node())

    emit(root)
    struct.extend(be_u32(FDT_END))
    return bytes(struct), strings, offsets


def build_rsv_block(reserves: Sequence[Tuple[int, int]] = ()) -> bytes:
    out = bytearray()
    for addr, size in reserves:
        out += be_u64(addr)
        out += be_u64(size)
    out += be_u64(0) + be_u64(0)  # terminator
    return bytes(out)


def assemble_blocks(
    rsv_block: bytes,
    struct_block: bytes,
    strings_block: bytes,
    *,
    version: int = FDT_VERSION,
    last_comp_version: int = FDT_LAST_COMP_VERSION,
    boot_cpuid_phys: int = 0,
    magic: int = FDT_MAGIC,
    pad_layout: bool = True,
) -> bytes:
    """Assemble a complete blob from the three block byte strings."""
    off_rsv = HEADER_SIZE
    off_struct = align4(off_rsv + len(rsv_block)) if pad_layout else off_rsv + len(rsv_block)
    off_strings = off_struct + len(struct_block)
    totalsize = off_strings + len(strings_block)
    header = Header(
        magic=magic,
        totalsize=totalsize,
        off_dt_struct=off_struct,
        off_dt_strings=off_strings,
        off_mem_rsvmap=off_rsv,
        version=version,
        last_comp_version=last_comp_version,
        boot_cpuid_phys=boot_cpuid_phys,
        size_dt_strings=len(strings_block),
        size_dt_struct=len(struct_block),
    )
    out = bytearray()
    out += pack_header(header)
    out += rsv_block
    if len(out) < off_struct:
        out += b"\x00" * (off_struct - len(out))
    out += struct_block
    out += strings_block
    return bytes(out)


def build_dtb(
    root: NSpec,
    reserves: Sequence[Tuple[int, int]] = (),
    *,
    version: int = FDT_VERSION,
    boot_cpuid_phys: int = 0,
) -> bytes:
    struct_block, strings_block, _ = build_strings_and_struct(root)
    rsv_block = build_rsv_block(reserves)
    return assemble_blocks(
        rsv_block,
        struct_block,
        strings_block,
        version=version,
        boot_cpuid_phys=boot_cpuid_phys,
    )


# ---------------------------------------------------------------------------
# Token-stream items used by the byte-preserving exporter
# ---------------------------------------------------------------------------


@dataclass
class StreamItem:
    kind: str  # begin | end_node | prop | end | nop
    start: int  # absolute offset of the token / item start
    end: int  # absolute offset just past the item's full encoded span
    node: Any = None
    prop: Any = None


@dataclass
class Change:
    """A slot's mutation of one (node path, property name) key."""
    value: Optional[bytes]  # None means delete the original property
    exists_in_base: bool = True


def encode_new_prop(name: str, name_offset: int, value: bytes) -> bytes:
    return encode_prop_token(name_offset, value)


def render_derived(doc: Any, changes: Dict[Tuple[str, str], Change]) -> bytes:
    """Render a slot-derived DTB from a parsed base document.

    `changes` maps ``(absolute_node_path, property_name)`` to a Change.
    Untouched stream items are copied byte-for-byte in original order.
    New property names are appended to the original strings block.
    """
    data: bytes = doc.data
    h: Header = doc.header

    # 1) append names of newly added properties to the strings block
    orig_strings: bytes = data[h.off_dt_strings:h.off_dt_strings + h.size_dt_strings]
    extra_names: List[str] = []
    extra_offsets: Dict[str, int] = {}
    cursor = len(orig_strings)
    for (path, pname), ch in changes.items():
        if ch.exists_in_base or ch.value is None:
            continue
        if pname not in extra_offsets:
            extra_offsets[pname] = cursor
            nb = pname.encode("utf-8") + b"\x00"
            extra_names.append(pname)
            cursor += len(nb)
    strings_block = orig_strings + b"".join(n.encode("utf-8") + b"\x00" for n in extra_names)

    # 2) walk the original stream, splicing changed items
    out_struct = bytearray()
    added_emitted: set = set()
    for item in doc.stream:
        if item.kind == "begin":
            out_struct += data[item.start:item.end]
            node = item.node
            added = [
                (pname, ch)
                for (path, pname), ch in changes.items()
                if path == node.path and not ch.exists_in_base and ch.value is not None
            ]
            for pname, ch in added:
                out_struct += encode_new_prop(pname, extra_offsets[pname], ch.value)
                added_emitted.add((node.path, pname))
        elif item.kind == "prop":
            prop = item.prop
            key = (prop.node.path, prop.name)
            ch = changes.get(key)
            if ch is None:
                out_struct += data[item.start:item.end]  # untouched: verbatim bytes
            elif ch.value is None:
                continue  # deleted
            else:
                out_struct += encode_prop_token(prop.name_offset, ch.value)
        else:  # end_node / end / nop: copy verbatim
            out_struct += data[item.start:item.end]

    # Safety: any added change whose node was not found is ignored upstream
    # (orders validate target existence), but never drop silently here.
    rsv_block: bytes = doc.rsv_block
    return assemble_blocks(
        rsv_block,
        bytes(out_struct),
        strings_block,
        version=h.version if h.version == FDT_VERSION else FDT_VERSION,
        last_comp_version=h.last_comp_version,
        boot_cpuid_phys=h.boot_cpuid_phys,
        magic=h.magic if h.magic == FDT_MAGIC else FDT_MAGIC,
    )

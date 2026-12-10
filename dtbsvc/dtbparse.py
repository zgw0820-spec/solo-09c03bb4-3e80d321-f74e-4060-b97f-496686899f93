"""Resilient v17 DTB parser + structural validator + address-map analysis.

Every diagnostic carries an absolute byte ``offset`` into the uploaded
blob and a human readable ``reason``.  Parsing never raises on malformed
input: it collects as many diagnostics as recovery allows, so the HTTP
process stays alive and callers get the full error list.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from .dtbformat import (
    FDT_BEGIN_NODE,
    FDT_END,
    FDT_END_NODE,
    FDT_NOP,
    FDT_PROP,
    FDT_MAGIC,
    FDT_VERSION,
    HEADER_SIZE,
    TOKEN_NAMES,
    Header,
    StreamItem,
    align4,
    read_u32,
    read_u64,
)


@dataclass
class Diagnostic:
    code: str
    reason: str
    offset: Optional[int] = None
    severity: str = "error"  # error | warning
    details: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        d: Dict[str, Any] = {"code": self.code, "reason": self.reason}
        if self.offset is not None:
            d["offset"] = self.offset
        if self.severity != "error":
            d["severity"] = self.severity
        if self.details:
            d["details"] = self.details
        return d


@dataclass
class Prop:
    name: str
    node: Optional["Node"]
    token_offset: int
    nameoff_offset: int
    name_offset: int  # relative offset inside the strings block (the token field)
    name_abs: int  # absolute file offset of the name bytes
    data_offset: int
    length: int
    value: bytes
    span_end: int

    @property
    def path(self) -> str:
        return self.node.path if self.node is not None else "?"


@dataclass
class Node:
    name: str
    begin_offset: int
    name_offset: int
    header_end: int
    end_offset: Optional[int]
    parent: Optional["Node"]
    children: List["Node"] = field(default_factory=list)
    props: List[Prop] = field(default_factory=list)
    path: str = "/"
    depth: int = 0


@dataclass
class MemReservation:
    address: int
    size: int
    offset: int


@dataclass
class DtbDocument:
    data: bytes
    header: Optional[Header]
    diagnostics: List[Diagnostic]
    nodes: List[Node]
    root: Optional[Node]
    stream: List[StreamItem]
    rsv_block: bytes
    rsv_end: int
    mem_reservations: List[MemReservation]
    node_by_path: Dict[str, Node]

    @property
    def errors(self) -> List[Diagnostic]:
        return [d for d in self.diagnostics if d.severity == "error"]

    @property
    def ok(self) -> bool:
        return not self.errors


# ---------------------------------------------------------------------------
# Header + block validation
# ---------------------------------------------------------------------------


@dataclass
class BlockLayout:
    rsv_start: int
    rsv_end: int
    struct_start: int
    struct_end_decl: int
    strings_start: int
    strings_end_decl: int
    mem_reservations: List[MemReservation]


def _validate_header_and_blocks(data: bytes, diags: List[Diagnostic]) -> Tuple[Optional[Header], Optional[BlockLayout]]:
    n = len(data)
    if n < HEADER_SIZE:
        diags.append(
            Diagnostic(
                "header_truncated",
                f"DTB header needs {HEADER_SIZE} bytes but only {n} available",
                offset=n,
                details={"need": HEADER_SIZE, "have": n},
            )
        )
        return None, None

    h = Header.unpack(data)

    if h.magic != FDT_MAGIC:
        diags.append(
            Diagnostic(
                "bad_magic",
                f"bad FDT magic 0x{h.magic:08x} at offset 0; expected 0x{FDT_MAGIC:08x}",
                offset=0,
                details={"actual": f"0x{h.magic:08x}", "expected": f"0x{FDT_MAGIC:08x}"},
            )
        )

    if h.version != FDT_VERSION:
        diags.append(
            Diagnostic(
                "unsupported_version",
                f"DTB version is {h.version}; this service derives/verifies v{FDT_VERSION} blobs",
                offset=20,
                details={"actual": h.version, "expected": FDT_VERSION},
            )
        )

    if h.last_comp_version > h.version:
        diags.append(
            Diagnostic(
                "bad_header_field",
                f"last_comp_version={h.last_comp_version} exceeds version={h.version}",
                offset=24,
            )
        )

    if h.totalsize < HEADER_SIZE:
        diags.append(
            Diagnostic(
                "totalsize_invalid",
                f"totalsize={h.totalsize} is smaller than header size {HEADER_SIZE}",
                offset=4,
            )
        )
    elif h.totalsize > n:
        diags.append(
            Diagnostic(
                "blob_truncated",
                f"header declares totalsize={h.totalsize} but uploaded blob has only {n} bytes "
                f"(tail truncated by {h.totalsize - n})",
                offset=n,
                details={"totalsize": h.totalsize, "length": n, "missing": h.totalsize - n},
            )
        )
    elif n > h.totalsize:
        diags.append(
            Diagnostic(
                "trailing_bytes",
                f"{n - h.totalsize} trailing byte(s) after declared totalsize={h.totalsize} are ignored",
                offset=h.totalsize,
                severity="warning",
                details={"trailing": n - h.totalsize},
            )
        )

    limit = h.totalsize if h.totalsize >= HEADER_SIZE else n

    # --- memory reservation block: scan (u64 addr, u64 size) until (0,0) ---
    rsv_start = h.off_mem_rsvmap
    mem_res: List[MemReservation] = []
    rsv_end = rsv_start
    if rsv_start < HEADER_SIZE:
        diags.append(
            Diagnostic(
                "block_overlap",
                f"memory reservation block starts at {rsv_start}, inside the 40-byte header",
                offset=rsv_start,
                details={"block": "mem_rsvmap", "header": [0, HEADER_SIZE]},
            )
        )
    if rsv_start % 8 != 0:
        diags.append(
            Diagnostic(
                "bad_alignment",
                f"off_mem_rsvmap={rsv_start} is not 8-byte aligned (u64 pairs)",
                offset=rsv_start,
            )
        )
    pos = rsv_start
    scan_limit = min(limit, n)
    terminated = False
    while pos + 16 <= scan_limit:
        addr = read_u64(data, pos)
        size = read_u64(data, pos + 8)
        mem_res.append(MemReservation(addr, size, pos))
        if addr == 0 and size == 0:
            rsv_end = pos + 16
            terminated = True
            break
        pos += 16
    if not terminated:
        diags.append(
            Diagnostic(
                "memrsv_unterminated",
                "memory reservation block has no (0,0) terminator before block end",
                offset=min(pos, n),
            )
        )
        rsv_end = min(pos, limit)

    struct_start = h.off_dt_struct
    struct_end_decl = struct_start + h.size_dt_struct
    strings_start = h.off_dt_strings
    strings_end_decl = strings_start + h.size_dt_strings

    if struct_start % 4 != 0:
        diags.append(
            Diagnostic(
                "bad_alignment",
                f"off_dt_struct={struct_start} is not 4-byte aligned",
                offset=struct_start,
            )
        )
    if h.size_dt_struct % 4 != 0:
        diags.append(
            Diagnostic(
                "bad_alignment",
                f"size_dt_struct={h.size_dt_struct} is not a multiple of 4",
                offset=struct_end_decl,
            )
        )
    if strings_start % 4 != 0:
        diags.append(
            Diagnostic(
                "bad_alignment",
                f"off_dt_strings={strings_start} is not 4-byte aligned",
                offset=strings_start,
            )
        )

    ranges = {
        "header": (0, HEADER_SIZE),
        "mem_rsvmap": (rsv_start, rsv_end),
        "structure": (struct_start, struct_end_decl),
        "strings": (strings_start, strings_end_decl),
    }

    # out-of-bounds (against declared totalsize)
    for name, (a, b) in ranges.items():
        if a < 0 or b > limit or a > limit:
            diags.append(
                Diagnostic(
                    "block_out_of_bounds",
                    f"{name} block range [{a}, {b}) exceeds declared blob bounds [0, {limit})",
                    offset=min(max(b, a), limit) if limit else n,
                    details={"block": name, "start": a, "end": b, "blob_end": limit},
                )
            )

    # pairwise overlap
    names = list(ranges)
    for i in range(len(names)):
        for j in range(i + 1, len(names)):
            na, nb = names[i], names[j]
            a0, a1 = ranges[na]
            b0, b1 = ranges[nb]
            lo, hi = max(a0, b0), min(a1, b1)
            if lo < hi:
                diags.append(
                    Diagnostic(
                        "block_overlap",
                        f"blocks '{na}' [{a0}, {a1}) and '{nb}' [{b0}, {b1}) overlap at [{lo}, {hi})",
                        offset=lo,
                        details={
                            "blocks": [na, nb],
                            "ranges": {na: [a0, a1], nb: [b0, b1]},
                            "overlap": [lo, hi],
                        },
                    )
                )

    layout = BlockLayout(
        rsv_start=rsv_start,
        rsv_end=rsv_end,
        struct_start=struct_start,
        struct_end_decl=struct_end_decl,
        strings_start=strings_start,
        strings_end_decl=strings_end_decl,
        mem_reservations=mem_res,
    )
    return h, layout


# ---------------------------------------------------------------------------
# Structure walk
# ---------------------------------------------------------------------------


def _parse_structure(data: bytes, h: Header, layout: BlockLayout, diags: List[Diagnostic]) -> Tuple[List[Node], Optional[Node], List[StreamItem], Dict[str, Node]]:
    nodes: List[Node] = []
    stream: List[StreamItem] = []
    by_path: Dict[str, Node] = {}
    stack: List[Node] = []
    root: Optional[Node] = None

    walk_end = min(layout.struct_end_decl, len(data))
    pos = layout.struct_start
    end_seen = False

    def current_parent() -> Optional[Node]:
        return stack[-1] if stack else None

    while pos + 4 <= walk_end:
        token_off = pos
        token = read_u32(data, pos)
        pos += 4

        if token == FDT_NOP:
            stream.append(StreamItem("nop", token_off, token_off + 4))
            continue

        if token == FDT_BEGIN_NODE:
            name_start = pos
            nul = data.find(b"\x00", name_start, walk_end)
            if nul < 0:
                diags.append(
                    Diagnostic(
                        "string_unterminated",
                        f"BEGIN_NODE name at offset {name_start} has no NUL terminator inside the structure block",
                        offset=name_start,
                        details={"kind": "node_name"},
                    )
                )
                name = data[name_start:walk_end].decode("utf-8", "replace")
                name_raw_len = walk_end - name_start
                name_field_end = walk_end
            else:
                name = data[name_start:nul].decode("utf-8", "replace")
                name_raw_len = nul - name_start + 1  # includes NUL
                name_field_end = name_start + align4(name_raw_len)
                if name_field_end > walk_end:
                    diags.append(
                        Diagnostic(
                            "truncated_name_field",
                            f"node '{name}' name padding reaches offset {name_field_end} past structure end {walk_end}",
                            offset=walk_end,
                        )
                    )
                    name_field_end = walk_end
            parent = current_parent()
            depth = len(stack)
            if parent is None:
                path = "/"
            else:
                path = (parent.path if parent.path != "/" else "") + "/" + name
            node = Node(
                name=name,
                begin_offset=token_off,
                name_offset=name_start,
                header_end=name_field_end,
                end_offset=None,
                parent=parent,
                depth=depth,
                path=path,
            )
            if parent is not None:
                if any(c.name == name for c in parent.children):
                    diags.append(
                        Diagnostic(
                            "duplicate_node_name",
                            f"sibling node name '{name}' under {parent.path or '/'} is not unique "
                            f"(first BEGIN at offset {parent.children[[c.name for c in parent.children].index(name)].begin_offset})",
                            offset=token_off,
                            details={"path": path, "parent": parent.path},
                        )
                    )
                parent.children.append(node)
            else:
                if root is not None:
                    diags.append(
                        Diagnostic(
                            "multiple_roots",
                            "more than one root BEGIN_NODE at top level",
                            offset=token_off,
                        )
                    )
                root = node
            nodes.append(node)
            by_path[path] = node
            stream.append(StreamItem("begin", token_off, name_field_end, node=node))
            stack.append(node)
            pos = name_field_end
            continue

        if token == FDT_END_NODE:
            stream.append(StreamItem("end_node", token_off, token_off + 4))
            if not stack:
                diags.append(
                    Diagnostic(
                        "token_mismatch",
                        "FDT_END_NODE at offset %d has no matching FDT_BEGIN_NODE" % token_off,
                        offset=token_off,
                        details={"token": TOKEN_NAMES.get(token, hex(token))},
                    )
                )
            else:
                node = stack.pop()
                node.end_offset = token_off
            continue

        if token == FDT_PROP:
            if pos + 8 > walk_end:
                diags.append(
                    Diagnostic(
                        "truncated_prop_header",
                        f"FDT_PROP at offset {token_off} lacks len/nameoff words (need 8 bytes)",
                        offset=token_off,
                    )
                )
                break
            length = read_u32(data, pos)
            nameoff = read_u32(data, pos + 4)
            len_off = pos
            nameoff_off = pos + 4
            data_start = pos + 8
            data_end = data_start + length
            span_end = data_start + align4(length)

            # name resolution in strings block
            str_abs = h.off_dt_strings + nameoff
            str_block_end = min(h.off_dt_strings + h.size_dt_strings, len(data))
            name = f"<bad-name@{nameoff}>"
            name_abs = str_abs
            if nameoff > h.size_dt_strings or str_abs >= len(data):
                diags.append(
                    Diagnostic(
                        "bad_name_offset",
                        f"property name offset {nameoff} (absolute {str_abs}) is outside strings block "
                        f"[ {h.off_dt_strings}, {h.off_dt_strings + h.size_dt_strings})",
                        offset=nameoff_off,
                        details={"nameoff": nameoff},
                    )
                )
            else:
                nul = data.find(b"\x00", str_abs, str_block_end)
                if nul < 0:
                    diags.append(
                        Diagnostic(
                            "string_unterminated",
                            f"property name at strings offset {nameoff} (file offset {str_abs}) has no NUL terminator",
                            offset=str_abs,
                            details={"kind": "property_name", "nameoff": nameoff},
                        )
                    )
                else:
                    name = data[str_abs:nul].decode("utf-8", "replace")
                    name_abs = str_abs

            value: bytes = b""
            if data_end > walk_end:
                diags.append(
                    Diagnostic(
                        "prop_value_truncated",
                        f"property '{name}' at offset {token_off} declares {length} value bytes but "
                        f"only {max(0, walk_end - data_start)} remain in the structure block/file",
                        offset=min(data_start, len(data)),
                        details={"name": name, "declared_length": length, "data_offset": data_start},
                    )
                )
                avail = max(0, walk_end - data_start)
                value = data[data_start:data_start + min(length, avail)]
                # cannot advance a well-formed span; stop the walk after recording
                prop = Prop(name, current_parent(), token_off, nameoff_off, nameoff, name_abs,
                             data_start, length, value, span_end)
                if current_parent() is not None:
                    current_parent().props.append(prop)
                stream.append(StreamItem("prop", token_off, min(span_end, walk_end), prop=prop))
                break
            value = data[data_start:data_end]

            parent = current_parent()
            if parent is None:
                diags.append(
                    Diagnostic(
                        "prop_outside_node",
                        f"FDT_PROP '{name}' at offset {token_off} appears outside any node",
                        offset=token_off,
                    )
                )
            else:
                if any(p.name == name for p in parent.props):
                    first = next(p for p in parent.props if p.name == name)
                    diags.append(
                        Diagnostic(
                            "duplicate_property_name",
                        f"property name '{name}' is duplicated in node {parent.path or '/'} "
                        f"(first FDT_PROP at offset {first.token_offset})",
                        offset=token_off,
                        details={"path": parent.path, "property": name},
                    )
                    )
                prop = Prop(name, parent, token_off, nameoff_off, nameoff, name_abs,
                            data_start, length, value, span_end)
                parent.props.append(prop)
                stream.append(StreamItem("prop", token_off, span_end, prop=prop))

            pos = span_end
            continue

        if token == FDT_END:
            stream.append(StreamItem("end", token_off, token_off + 4))
            end_seen = True
            pos += 4
            break

        diags.append(
            Diagnostic(
                "invalid_token",
                f"illegal/unknown FDT token 0x{token:08x} at offset {token_off}; "
                f"expected one of 1(BEGIN_NODE)/2(END_NODE)/3(PROP)/4(NOP)/9(END)",
                offset=token_off,
                details={"token": token, "token_hex": f"0x{token:08x}"},
            )
        )
        break

    if not end_seen:
        if not any(d.code == "invalid_token" for d in diags):
            if pos < walk_end and walk_end - pos < 4:
                diags.append(
                    Diagnostic(
                        "truncated_token",
                        f"structure stream ends with only {walk_end - pos} byte(s) of a token at offset {pos} "
                        "(tail truncated)",
                        offset=pos,
                        details={"remaining_bytes": walk_end - pos},
                    )
                )
            else:
                diags.append(
                    Diagnostic(
                        "missing_fdt_end",
                        "structure block ends without FDT_END (0x00000009) token",
                        offset=min(layout.struct_end_decl, len(data)),
                    )
                )

    if stack:
        for node in stack:
            diags.append(
                Diagnostic(
                    "node_not_closed",
                    f"node '{node.name or '<root>'}' at offset {node.begin_offset} ({node.path}) "
                    "has no matching FDT_END_NODE",
                    offset=node.begin_offset,
                    details={"path": node.path, "begin_offset": node.begin_offset},
                )
            )

    if end_seen and pos < walk_end:
        diags.append(
            Diagnostic(
                "tokens_after_end",
                f"{walk_end - pos} byte(s) of structure tokens follow FDT_END at offset {pos}",
                offset=pos,
                severity="warning",
            )
        )

    return nodes, root, stream, by_path


def _check_phandles(doc: DtbDocument, diags: List[Diagnostic]) -> None:
    phandle_defs: Dict[int, List[Node]] = {}
    for node in doc.nodes:
        for prop in node.props:
            if prop.name != "phandle":
                continue
            if prop.length != 4:
                diags.append(
                    Diagnostic(
                        "invalid_phandle",
                        f"phandle in {node.path} at offset {prop.data_offset} must be exactly one "
                        f"u32 cell, got {prop.length} bytes",
                        offset=prop.token_offset,
                        details={"path": node.path, "length": prop.length},
                    )
                )
                continue
            value = read_u32(prop.value, 0)
            if value == 0:
                diags.append(
                    Diagnostic(
                        "invalid_phandle",
                        f"phandle in {node.path} at offset {prop.data_offset} is 0; phandle values must be nonzero",
                        offset=prop.data_offset,
                        details={"path": node.path, "value": 0},
                    )
                )
            phandle_defs.setdefault(value, []).append(node)
    for value, owners in phandle_defs.items():
        if len(owners) > 1:
            owner_offsets = [
                p.data_offset for n in owners for p in n.props
                if p.name == "phandle" and p.length == 4 and read_u32(p.value, 0) == value
            ]
            diags.append(
                Diagnostic(
                    "duplicate_phandle",
                    f"phandle value 0x{value:08x} ({value}) is defined by {len(owners)} nodes: "
                    + ", ".join(f"{n.path} (phandle byte offset {off})"
                                for n, off in zip(owners, owner_offsets[:len(owners)])),
                    offset=owner_offsets[0] if owner_offsets else None,
                    details={
                        "phandle": value,
                        "nodes": [n.path for n in owners],
                        "offsets": owner_offsets,
                    },
                )
            )
    # Reference integrity (warning only: arbitrary vendor properties may carry cells).
    defined = set(phandle_defs)
    for node in doc.nodes:
        for prop in node.props:
            if prop.name in ("interrupt-parent",) or prop.name.endswith("-phandle"):
                if prop.length == 4:
                    ref = read_u32(prop.value, 0)
                    if ref != 0 and ref not in defined:
                        diags.append(
                            Diagnostic(
                                "dangling_phandle_ref",
                                f"{prop.name} in {node.path} references phandle 0x{ref:08x} "
                                "which no node defines",
                                offset=prop.data_offset,
                                severity="warning",
                                details={"path": node.path, "reference": ref},
                            )
                        )


def parse_document(data: bytes) -> DtbDocument:
    """Parse and fully validate a DTB blob. Never raises for bad input."""
    diags: List[Diagnostic] = []
    if not isinstance(data, (bytes, bytearray)):
        data = bytes(data)
    data = bytes(data)

    h, layout = _validate_header_and_blocks(data, diags)
    if h is None or layout is None:
        return DtbDocument(
            data=data, header=None, diagnostics=diags, nodes=[], root=None,
            stream=[], rsv_block=b"", rsv_end=0, mem_reservations=[], node_by_path={},
        )

    nodes, root, stream, by_path = _parse_structure(data, h, layout, diags)

    rsv_block = data[layout.rsv_start:layout.rsv_end] if layout.rsv_end >= layout.rsv_start else b""
    doc = DtbDocument(
        data=data,
        header=h,
        diagnostics=diags,
        nodes=nodes,
        root=root,
        stream=stream,
        rsv_block=rsv_block,
        rsv_end=layout.rsv_end,
        mem_reservations=layout.mem_reservations,
        node_by_path=by_path,
    )
    if root is not None and not any(d.code in ("invalid_token", "header_truncated") for d in diags):
        _check_phandles(doc, diags)
    return doc


# ---------------------------------------------------------------------------
# Address map: reg decoding with parent cell widths + enablement
# ---------------------------------------------------------------------------


@dataclass
class RegInterval:
    path: str
    node_name: str
    address: int
    size: int
    end: int
    ac: int
    sc: int
    offset: int
    entry_index: int
    is_memory: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return {
            "path": self.path,
            "node": self.node_name,
            "address": self.address,
            "size": self.size,
            "end": self.end,
            "address_cells": self.ac,
            "size_cells": self.sc,
            "offset": self.offset,
            "entry": self.entry_index,
            "is_memory": self.is_memory,
            "start_hex": f"0x{self.address:x}",
            "size_hex": f"0x{self.size:x}",
            "end_hex": f"0x{self.end:x}",
        }


def get_prop(node: Optional[Node], name: str) -> Optional[Prop]:
    if node is None:
        return None
    return next((p for p in node.props if p.name == name), None)


def status_disabled(node: Node) -> bool:
    """A node is disabled iff itself or any ancestor has status="disabled"."""
    cur: Optional[Node] = node
    while cur is not None:
        p = get_prop(cur, "status")
        if p is not None:
            text = p.value.rstrip(b"\x00").decode("utf-8", "replace").strip()
            if text == "disabled":
                return True
        cur = cur.parent
    return False


def node_enabled(node: Node) -> bool:
    return not status_disabled(node)


def cell_widths(parent: Optional[Node]) -> Tuple[int, int, List[Diagnostic]]:
    """Return (#address-cells, #size-cells) of a parent; libfdt defaults are 1/1."""
    diags: List[Diagnostic] = []
    ac, sc = 1, 1
    pac = get_prop(parent, "#address-cells")
    if pac is not None:
        if pac.length == 4:
            ac = read_u32(pac.value, 0)
        else:
            diags.append(Diagnostic(
                "bad_cell_property",
                f"#address-cells in {parent.path if parent else '/'} must be one u32 cell "
                f"(got {pac.length} bytes)",
                offset=pac.token_offset,
            ))
    psc = get_prop(parent, "#size-cells")
    if psc is not None:
        if psc.length == 4:
            sc = read_u32(psc.value, 0)
        else:
            diags.append(Diagnostic(
                "bad_cell_property",
                f"#size-cells in {parent.path if parent else '/'} must be one u32 cell "
                f"(got {psc.length} bytes)",
                offset=psc.token_offset,
            ))
    return ac, sc, diags


@dataclass
class AddressMap:
    intervals: List[RegInterval]
    memory_intervals: List[RegInterval]
    enabled_paths: List[str]
    disabled_paths: List[str]
    diagnostics: List[Diagnostic]
    node_overlaps: List[Tuple[RegInterval, RegInterval]]

    def other_intervals(self) -> List[RegInterval]:
        return [i for i in self.intervals if not i.is_memory]


def intervals_overlap(a_start: int, a_end: int, b_start: int, b_end: int) -> bool:
    return max(a_start, b_start) < min(a_end, b_end)


def build_address_map(doc: DtbDocument) -> AddressMap:
    diags: List[Diagnostic] = []
    intervals: List[RegInterval] = []
    enabled: List[str] = []
    disabled: List[str] = []

    for node in doc.nodes:
        if not node_enabled(node):
            disabled.append(node.path)
            continue
        enabled.append(node.path)

        reg = get_prop(node, "reg")
        if reg is None:
            continue
        parent = node.parent
        ac, sc, cd = cell_widths(parent)
        diags.extend(cd)
        if ac not in (1, 2) or sc not in (0, 1, 2):
            diags.append(Diagnostic(
                "unsupported_cell_width",
                f"parent {parent.path if parent else '/'} declares #address-cells={ac} "
                f"#size-cells={sc}; only address width 1/2 and size width 0/1/2 are supported",
                offset=reg.token_offset,
                details={"path": node.path, "address_cells": ac, "size_cells": sc},
            ))
            continue
        if sc == 0:
            # Address-only reg entries (e.g. CPUs): no positive-length interval.
            unit = ac * 4
            if reg.length % unit != 0:
                diags.append(Diagnostic(
                    "malformed_reg",
                    f"reg in {node.path} length {reg.length} is not a multiple of {unit} "
                    f"(={ac} address cell(s), 0 size cells)",
                    offset=reg.data_offset,
                ))
            continue

        unit = (ac + sc) * 4
        if reg.length % unit != 0:
            diags.append(Diagnostic(
                "malformed_reg",
                f"reg in {node.path} length {reg.length} is not a multiple of {unit} "
                f"(= {ac}+{sc} cells x 4 bytes)",
                offset=reg.data_offset,
                details={"path": node.path, "length": reg.length, "unit": unit},
            ))
            continue

        is_memory = parent is doc.root and node.name.split("@", 1)[0] == "memory"
        count = reg.length // unit
        for idx in range(count):
            base = reg.data_offset + idx * unit
            addr = 0
            for k in range(ac):
                addr = (addr << 32) | read_u32(doc.data, base + k * 4)
            size_off = base + ac * 4
            size = 0
            for k in range(sc):
                size = (size << 32) | read_u32(doc.data, size_off + k * 4)
            if size == 0:
                diags.append(Diagnostic(
                    "reg_zero_length",
                    f"reg entry #{idx} in {node.path} has size 0; only positive-length intervals are allowed",
                    offset=size_off,
                    details={"path": node.path, "entry": idx},
                ))
                continue
            end = addr + size
            max_end = 1 << (32 * ac)
            if end > max_end:
                diags.append(Diagnostic(
                    "reg_overflow",
                    f"reg entry #{idx} in {node.path} [{addr:#x}, {end:#x}) overflows "
                    f"{32 * ac}-bit address space (limit {max_end:#x})",
                    offset=base,
                    details={"path": node.path, "address": addr, "size": size, "end": end},
                ))
                continue
            intervals.append(RegInterval(
                path=node.path, node_name=node.name, address=addr, size=size, end=end,
                ac=ac, sc=sc, offset=reg.data_offset, entry_index=idx, is_memory=is_memory,
            ))

    memory_iv = [i for i in intervals if i.is_memory]
    others = [i for i in intervals if not i.is_memory]
    overlaps: List[Tuple[RegInterval, RegInterval]] = []
    for i in range(len(others)):
        for j in range(i + 1, len(others)):
            if intervals_overlap(others[i].address, others[i].end, others[j].address, others[j].end):
                overlaps.append((others[i], others[j]))

    return AddressMap(
        intervals=intervals,
        memory_intervals=memory_iv,
        enabled_paths=enabled,
        disabled_paths=disabled,
        diagnostics=diags,
        node_overlaps=overlaps,
    )


def merge_intervals(ivs: List[RegInterval]) -> List[Tuple[int, int]]:
    if not ivs:
        return []
    ordered = sorted((i.address, i.end) for i in ivs)
    merged: List[List[int]] = []
    for a, b in ordered:
        if not merged or a > merged[-1][1]:
            merged.append([a, b])
        else:
            merged[-1][1] = max(merged[-1][1], b)
    return [(a, b) for a, b in merged]


def contained_in_union(start: int, end: int, union: List[Tuple[int, int]]) -> bool:
    for a, b in union:
        if start >= a and end <= b:
            return True
    return False

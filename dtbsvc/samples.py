"""Built-in deterministic DTB samples.

Six canonical samples are shipped:

  valid-v17              A realistic chassis base (1/2-cell regs, status
                         chains, unique phandles, mem-rsv entries).
  valid-minimal          The smallest legal v17 blob (extra happy sample).
  bad-magic              Magic word corrupted.
  bad-block-overlap      Header makes the strings block overlap the
                         structure block and run out of bounds.
  bad-token              An illegal token (0x00000007) in the stream.
  bad-string-unterminated A property-name string with no NUL terminator.
  bad-truncated-tail     File cut mid-structure (broken tail).

Each sample exposes ``expected_codes`` so the API catalog and tests can
assert the validator behaviour without depending on exact wording.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Dict, List, Optional

from .dtbformat import (
    FDT_END,
    FDT_END_NODE,
    FDT_PROP,
    Header,
    NSpec,
    assemble_blocks,
    be_u32,
    build_dtb,
    build_rsv_block,
    encode_begin_token,
    encode_prop_token,
    prop_string,
    prop_strings,
    prop_u32,
)
from .dtbparse import parse_document


@dataclass
class Sample:
    id: str
    title: str
    category: str
    description: str
    expected_codes: List[str]
    builder: object = field(repr=False)

    def bytes(self) -> bytes:
        return self.builder()  # type: ignore[operator]


# ---------------------------------------------------------------------------
# Valid chassis base tree
# ---------------------------------------------------------------------------


def _chassis_root() -> NSpec:
    root = NSpec(
        "",
        props=[
            ("#address-cells", prop_u32([2])),
            ("#size-cells", prop_u32([2])),
            ("model", prop_string("GSB Chassis Slot Base")),
            ("compatible", prop_strings(["gsb,chassis-base", "gsb,chassis"])),
            ("serial-number", prop_string("BASE-495F3B8A")),
        ],
    )

    chosen = NSpec(
        "chosen",
        props=[("stdout-path", prop_string("/soc@10000000/uart@10000000"))],
    )
    root.child(chosen)

    # Enabled /memory: 2-cell reg, [0x80000000, 0xc0000000) = 1 GiB.
    memory = NSpec(
        "memory@80000000",
        props=[
            ("device_type", prop_string("memory")),
            ("reg", prop_u32([0x0, 0x80000000, 0x0, 0x40000000])),
        ],
    )
    root.child(memory)

    # Firmware carve-out sitting inside /memory: an "other enabled node"
    # whose reg reservations must not overlap. [0x80000000, 0x80200000).
    firmware = NSpec(
        "firmware@80000000",
        props=[
            ("compatible", prop_string("gsb,firmware-carveout")),
            ("reg", prop_u32([0x0, 0x80000000, 0x0, 0x00200000])),
            ("status", prop_string("okay")),
            ("phandle", prop_u32([0x00000030])),
        ],
    )
    root.child(firmware)

    cpus = NSpec(
        "cpus",
        props=[
            ("#address-cells", prop_u32([1])),
            ("#size-cells", prop_u32([0])),
        ],
    )
    cpus.child(NSpec("cpu@0", props=[
        ("reg", prop_u32([0])),
        ("status", prop_string("okay")),
        ("phandle", prop_u32([0x00000001])),
    ]))
    cpus.child(NSpec("cpu@1", props=[
        ("reg", prop_u32([1])),
        ("status", prop_string("disabled")),
        ("phandle", prop_u32([0x00000002])),
    ]))
    root.child(cpus)

    soc = NSpec(
        "soc@10000000",
        props=[
            ("#address-cells", prop_u32([1])),
            ("#size-cells", prop_u32([1])),
            ("compatible", prop_string("gsb,soc")),
            ("ranges", b""),
            ("phandle", prop_u32([0x00000010])),
        ],
    )
    soc.child(NSpec("uart@10000000", props=[
        ("compatible", prop_string("ns16550a")),
        ("reg", prop_u32([0x10000000, 0x00001000])),
        ("interrupts", prop_u32([4, 4])),
        ("interrupt-parent", prop_u32([0x00000020])),
        ("status", prop_string("okay")),
        ("phandle", prop_u32([0x00000011])),
    ]))
    soc.child(NSpec("ethernet@10010000", props=[
        ("compatible", prop_string("gsb,ethernet")),
        ("reg", prop_u32([0x10010000, 0x00002000])),
        ("status", prop_string("okay")),
        ("phandle", prop_u32([0x00000012])),
    ]))
    soc.child(NSpec("spi@10020000", props=[
        ("reg", prop_u32([0x10020000, 0x00001000])),
        ("status", prop_string("disabled")),
    ]))
    soc.child(NSpec("i2c@10030000", props=[
        ("reg", prop_u32([0x10030000, 0x00001000])),
        ("status", prop_string("okay")),
    ]))
    soc.child(NSpec("intc@10040000", props=[
        ("compatible", prop_string("gsb,intc")),
        ("reg", prop_u32([0x10040000, 0x00001000])),
        ("interrupt-controller", b""),
        ("#interrupt-cells", prop_u32([1])),
        ("status", prop_string("okay")),
        ("phandle", prop_u32([0x00000020])),
    ]))
    root.child(soc)

    bays = NSpec(
        "slot-bays",
        props=[
            ("#address-cells", prop_u32([1])),
            ("#size-cells", prop_u32([1])),
            ("compatible", prop_string("gsb,slot-bays")),
        ],
    )
    bays.child(NSpec("slot@0", props=[
        ("reg", prop_u32([0x00000000, 0x00010000])),
        ("status", prop_string("okay")),
    ]))
    bays.child(NSpec("slot@1", props=[
        ("reg", prop_u32([0x00010000, 0x00010000])),
        ("status", prop_string("okay")),
    ]))
    root.child(bays)

    aliases = NSpec("aliases", props=[
        ("serial0", prop_string("/soc@10000000/uart@10000000")),
        ("ethernet0", prop_string("/soc@10010000/ethernet@10010000")),
    ])
    root.child(aliases)
    return root


def _build_valid_v17() -> bytes:
    return build_dtb(_chassis_root(), reserves=[(0x80000000, 0x00200000)])


def _build_valid_minimal() -> bytes:
    root = NSpec(
        "",
        props=[
            ("model", prop_string("minimal-v17")),
            ("#address-cells", prop_u32([1])),
            ("#size-cells", prop_u32([1])),
        ],
        children=[
            NSpec("memory@80000000", props=[
                ("device_type", prop_string("memory")),
                ("reg", prop_u32([0x80000000, 0x1000000])),
            ]),
            NSpec("soc@10000000", props=[
                ("#address-cells", prop_u32([1])),
                ("#size-cells", prop_u32([1])),
            ], children=[
                NSpec("uart@10000000", props=[
                    ("reg", prop_u32([0x10000000, 0x1000])),
                    ("status", prop_string("okay")),
                ]),
            ]),
        ],
    )
    return build_dtb(root)


# ---------------------------------------------------------------------------
# Bad samples (byte-level crafting so offsets are deterministic)
# ---------------------------------------------------------------------------


def _build_bad_magic() -> bytes:
    buf = bytearray(_build_valid_v17())
    struct.pack_into(">I", buf, 0, 0x12345678)
    return bytes(buf)


def _build_bad_block_overlap() -> bytes:
    buf = bytearray(_build_valid_v17())
    h = Header.unpack(bytes(buf))
    # Move the strings block start into the middle of the structure block and
    # inflate its declared size so it overlaps structure and runs past EOF.
    new_strings_off = h.off_dt_struct + 4
    new_strings_size = h.size_dt_struct + 0x1000
    struct.pack_into(">I", buf, 12, new_strings_off)   # off_dt_strings
    struct.pack_into(">I", buf, 32, new_strings_size)  # size_dt_strings
    return bytes(buf)


def _build_bad_token() -> bytes:
    struct_block = encode_begin_token("")  # root BEGIN token + empty-name field (8 bytes)
    bad_token_relative = len(struct_block)
    struct_block += be_u32(0x00000007)  # illegal token at struct-relative offset 8
    # Well-framed tail (a recovering parser stops at the illegal token).
    struct_block += be_u32(FDT_END_NODE)
    struct_block += be_u32(FDT_END)
    data = assemble_blocks(build_rsv_block(), struct_block, b"")
    h = Header.unpack(data)
    _build_bad_token.last_bad_offset = h.off_dt_struct + bad_token_relative  # type: ignore[attr-defined]
    return data


def _build_bad_string_unterminated() -> bytes:
    strings_block = b"unterminated-property-name"  # deliberately no NUL
    struct_block = encode_begin_token("")
    struct_block += encode_prop_token(0, be_u32(0xDEADBEEF))  # nameoff = 0
    struct_block += be_u32(FDT_END_NODE)
    struct_block += be_u32(FDT_END)
    data = assemble_blocks(build_rsv_block(), struct_block, strings_block)
    h = Header.unpack(data)
    _build_bad_string_unterminated.bad_name_offset = h.off_dt_strings  # type: ignore[attr-defined]
    return data


def _build_bad_truncated_tail() -> bytes:
    full = _build_valid_v17()
    h = Header.unpack(full)
    # Cut 10 bytes into the structure block: root BEGIN (4) + empty root name
    # field (4) + 2 bytes of the first FDT_PROP token -> broken tail.
    cut = h.off_dt_struct + 10
    _build_bad_truncated_tail.cut_offset = cut  # type: ignore[attr-defined]
    return full[:cut]


# ---------------------------------------------------------------------------
# Registry
# ---------------------------------------------------------------------------

SAMPLES: List[Sample] = [
    Sample(
        id="valid-v17",
        title="合法机箱底座 v17（双/单单元 reg、status 链、唯一 phandle）",
        category="valid",
        description="Rich chassis base: 2-cell root /memory and firmware carve-out, "
                    "1-cell SoC and slot-bay regs, a disabled CPU and SPI, unique phandles, "
                    "one memory-reservation entry.",
        expected_codes=[],
        builder=_build_valid_v17,
    ),
    Sample(
        id="valid-minimal",
        title="最小合法 v17 设备树",
        category="valid",
        description="Smallest complete legal v17 blob with /memory and one enabled UART.",
        expected_codes=[],
        builder=_build_valid_minimal,
    ),
    Sample(
        id="bad-magic",
        title="坏魔数",
        category="bad_magic",
        description="Valid base with the FDT magic word at offset 0 replaced by 0x12345678.",
        expected_codes=["bad_magic"],
        builder=_build_bad_magic,
    ),
    Sample(
        id="bad-block-overlap",
        title="块越界与重叠",
        category="block_overlap",
        description="Header points the strings block inside the structure block and declares "
                    "a size that runs past totalsize, producing block_overlap and "
                    "block_out_of_bounds diagnostics.",
        expected_codes=["block_overlap", "block_out_of_bounds"],
        builder=_build_bad_block_overlap,
    ),
    Sample(
        id="bad-token",
        title="令牌失配（非法令牌 0x00000007）",
        category="token_mismatch",
        description="Structure stream contains an illegal FDT token 0x00000007 where a "
                    "BEGIN/END/PROP/NOP/END token is required.",
        expected_codes=["invalid_token", "node_not_closed"],
        builder=_build_bad_token,
    ),
    Sample(
        id="bad-string-unterminated",
        title="字符串未闭合",
        category="string_unterminated",
        description="A property name in the strings block is missing its NUL terminator.",
        expected_codes=["string_unterminated"],
        builder=_build_bad_string_unterminated,
    ),
    Sample(
        id="bad-truncated-tail",
        title="断尾（结构块中途截断）",
        category="truncated_tail",
        description="File truncated 10 bytes into the structure block, mid-token; header "
                    "totalsize no longer matches the uploaded length.",
        expected_codes=["blob_truncated", "truncated_token", "node_not_closed"],
        builder=_build_bad_truncated_tail,
    ),
]

_SAMPLE_BY_ID: Dict[str, Sample] = {s.id: s for s in SAMPLES}


def list_samples() -> List[Sample]:
    return list(SAMPLES)


def get_sample(sample_id: str) -> Optional[Sample]:
    return _SAMPLE_BY_ID.get(sample_id)


def sample_bytes(sample_id: str) -> bytes:
    s = _SAMPLE_BY_ID[sample_id]
    return s.bytes()


def sample_catalog() -> List[Dict[str, object]]:
    out = []
    for s in SAMPLES:
        item: Dict[str, object] = {
            "id": s.id,
            "title": s.title,
            "category": s.category,
            "description": s.description,
            "expected_codes": s.expected_codes,
            "endpoints": {
                "dtb": f"/api/v1/samples/{s.id}/dtb",
                "report": f"/api/v1/samples/{s.id}/report",
            },
        }
        out.append(item)
    return out


def verify_builtin_samples() -> Dict[str, object]:
    """Run the validator over every built-in sample; used by self-tests/CLI."""
    result: Dict[str, object] = {}
    for s in SAMPLES:
        data = s.bytes()
        doc = parse_document(data)
        codes = [d.code for d in doc.diagnostics if d.severity == "error"]
        result[s.id] = {
            "size": len(data),
            "ok": doc.ok,
            "codes": codes,
            "diagnostics": [d.to_dict() for d in doc.diagnostics],
            "has_expected": any(c in codes for c in s.expected_codes) if s.expected_codes else doc.ok,
        }
    return result

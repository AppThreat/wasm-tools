"""Bytecode interpreter detection (WASM-VM-011)."""

from __future__ import annotations

import random

from wasm_tools.api import parse_wasm_bytes

LOCAL_GET, LOCAL_SET, LOCAL_TEE = 0x20, 0x21, 0x22
I32_CONST, LOAD8_U = 0x41, 0x2D
ADD, MUL, XOR, SHR_U, AND = 0x6A, 0x6C, 0x73, 0x76, 0x71


def _uleb(value: int) -> bytes:
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        out.append(byte | (0x80 if value else 0))
        if not value:
            return bytes(out)


def _sleb(value: int) -> bytes:
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if (value == 0 and not byte & 0x40) or (value == -1 and byte & 0x40):
            out.append(byte)
            return bytes(out)
        out.append(byte | 0x80)


def _const(value: int) -> bytes:
    return bytes([I32_CONST]) + _sleb(value)


def _section(section_id: int, body: bytes) -> bytes:
    return bytes([section_id]) + _uleb(len(body)) + body


# Local 0 is the program counter, local 1 the address of the current opcode.
ADVANCE = (
    bytes([LOCAL_GET, 0, LOCAL_GET, 0]) + _const(1) + bytes([ADD, LOCAL_SET, 0, LOCAL_SET, 1])
)
LOAD = bytes([LOCAL_GET, 1, LOAD8_U, 0, 0])
PLAIN_FETCH = ADVANCE + LOAD
MASKED_FETCH = PLAIN_FETCH + _const(0x7F) + bytes([AND])
CONSTANT_XOR_FETCH = PLAIN_FETCH + _const(0x5A) + bytes([XOR])
KEYED_FETCH = (
    PLAIN_FETCH
    + bytes([LOCAL_GET, 1])
    + _const(0x1234567)
    + bytes([MUL])
    + _const(24)
    + bytes([SHR_U, XOR])
)
# Keyed, but the address never moves: a table lookup, not a program counter.
STATIC_ADDRESS_FETCH = LOAD + bytes([LOCAL_GET, 1]) + _const(24) + bytes([SHR_U, XOR])


def _module(fetch: bytes, handlers: int, data: bytes = b"") -> bytes:
    """One function: a loop dispatching ``fetch`` over ``handlers`` blocks."""
    code = bytes([0x03, 0x40])  # loop
    code += bytes([0x02, 0x40]) * (handlers + 1)
    code += fetch
    code += b"\x0e" + _uleb(handlers) + b"".join(_uleb(i) for i in range(handlers + 1))
    code += b"\x0b"
    for depth in range(handlers, 0, -1):
        code += b"\x0c" + _uleb(depth) + b"\x0b"  # br back to the loop; end
    code += b"\x0b\x0b"
    body = b"\x01\x02\x7f" + code  # two i32 locals
    module = b"\0asm\x01\0\0\0"
    module += _section(1, b"\x01\x60\0\0") + _section(3, b"\x01\0") + _section(5, b"\x01\0\x01")
    module += _section(10, b"\x01" + _uleb(len(body)) + body)
    if data:
        module += _section(11, b"\x01\0" + _const(1024) + b"\x0b" + _uleb(len(data)) + data)
    return module


def encoded_vm_module() -> bytes:
    """A module whose dispatcher decodes each opcode with its address."""
    return _module(KEYED_FETCH, 32)


def _analysis(module: bytes) -> dict:
    report = parse_wasm_bytes(module, filename="vm.wasm")
    assert report["errors"] == []
    return report["analysis"]


def _finding(analysis: dict) -> dict | None:
    return next((f for f in analysis["findings"] if f["id"] == "WASM-VM-011"), None)


def test_address_keyed_fetch_is_a_finding():
    analysis = _analysis(_module(KEYED_FETCH, 32))
    detection = analysis["detections"]["bytecode_vm"]
    assert detection["encoded_fetch"] is True
    assert detection["confidence"] == "high"
    (interpreter,) = detection["interpreters"]
    assert interpreter["function_index"] == 0
    assert interpreter["handlers"] == 32
    assert interpreter["opcode_width"] == 1
    assert interpreter["fetch_encoding"] == "address-keyed"
    assert "vm.bytecode-interpreter" in analysis["capabilities"]
    finding = _finding(analysis)
    assert finding is not None
    assert finding["severity"] == "medium"
    assert finding["evidence"]["packed_segments"] == []


def test_packed_program_data_raises_the_severity():
    data = random.Random(7).randbytes(8192)
    finding = _finding(_analysis(_module(KEYED_FETCH, 32, data)))
    assert finding is not None
    assert finding["severity"] == "high"
    assert [s["segment_index"] for s in finding["evidence"]["packed_segments"]] == [0]


def test_ordinary_interpreters_are_detected_without_a_finding():
    for fetch, encoding in (
        (PLAIN_FETCH, "plain"),
        (MASKED_FETCH, "plain"),
        (CONSTANT_XOR_FETCH, "constant-xor"),
    ):
        analysis = _analysis(_module(fetch, 100))
        detection = analysis["detections"]["bytecode_vm"]
        assert detection["encoded_fetch"] is False
        assert detection["interpreters"][0]["fetch_encoding"] == encoding
        assert "vm.bytecode-interpreter" in analysis["capabilities"]
        assert _finding(analysis) is None


def test_lexer_sized_plain_dispatch_is_not_an_interpreter():
    analysis = _analysis(_module(PLAIN_FETCH, 43))
    assert "bytecode_vm" not in analysis["detections"]
    assert "vm.bytecode-interpreter" not in analysis["capabilities"]


def test_small_keyed_dispatch_is_not_reported():
    assert "bytecode_vm" not in _analysis(_module(KEYED_FETCH, 8))["detections"]


def test_address_that_never_advances_is_not_a_program_counter():
    assert "bytecode_vm" not in _analysis(_module(STATIC_ADDRESS_FETCH, 100))["detections"]

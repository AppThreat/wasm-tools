"""Bytecode interpreter detection.

A module can carry a second program that its own code interprets: Lua,
QuickJS and regex engines do this openly, and code-virtualising protectors
do it to keep the real logic out of the wasm function bodies. Both share one
shape, a loop that loads an opcode through a program counter, advances the
counter, and dispatches on the opcode with a wide ``br_table``.

What separates the two is the fetch. An ordinary interpreter dispatches on
the loaded value, perhaps masked or shifted to isolate an opcode field. A
protector decodes it first, typically by XOR with a key derived from the
address, so neither the opcodes nor the operands can be read from the data
segment. The finding rests on that keyed decode; an interpreter with a plain
fetch is reported as a detection and a capability only.

The dispatch value is evaluated symbolically over the straight-line run that
ends at the ``br_table``. A program counter kept in linear memory or in a
global, or an opcode fetched in an earlier block, is not resolved and the
function is not reported.
"""

from __future__ import annotations

from typing import Any, Iterator, Optional

# Distinct handler blocks a dispatcher must reach. With a plain fetch the
# shape is also that of a lexer switching over input bytes, so the bar is
# high: llhttp (23), the Prisma formatter (20) and the oxc parser (43) stay
# below it, SQLite (153), QuickJS (219) and the .NET interpreter (658) reach
# it. Nothing decodes its own input text by address, so a keyed fetch needs
# less.
VM_MIN_HANDLERS_PLAIN = 64
VM_MIN_HANDLERS_ENCODED = 16
# Bound on the straight-line run evaluated before a br_table.
VM_FETCH_WINDOW = 96
# Largest step, in bytes, that still reads as advancing a program counter.
VM_MAX_STEP = 16
VM_REPORTED_FUNCTIONS = 20

_FETCH_WIDTH = {
    "i32.load8_u": 1,
    "i32.load8_s": 1,
    "i32.load16_u": 2,
    "i32.load16_s": 2,
    "i32.load": 4,
}
_BINARY_OPS = frozenset(
    f"i32.{name}"
    for name in (
        "add sub mul div_s div_u rem_s rem_u and or xor shl shr_s shr_u rotl rotr "
        "eq ne lt_s lt_u gt_s gt_u le_s le_u ge_s ge_u"
    ).split()
)
_UNARY_OPS = frozenset({"i32.eqz", "i32.clz", "i32.ctz", "i32.popcnt", "i32.extend8_s", "i32.extend16_s"})
_BLOCK_OPENERS = frozenset({"block", "loop", "if", "try", "try_table"})
# Instructions the evaluated run cannot cross. br_if is not one of them:
# the code after it is its fall-through path.
_RUN_BREAKERS = _BLOCK_OPENERS | {
    "br",
    "br_table",
    "return",
    "return_call",
    "return_call_indirect",
    "return_call_ref",
    "unreachable",
    "throw",
    "throw_ref",
    "rethrow",
    "end",
    "else",
    "delegate",
    "catch",
    "catch_all",
}

# Expression nodes: ("local", index), ("const", value), ("load", op, address),
# ("op", name, operand...) and UNKNOWN. A local node is the value the local
# held when the run began.
Node = tuple[Any, ...]
UNKNOWN: Node = ("unknown",)


def _imm(ins: dict[str, Any]) -> Optional[int]:
    imms = ins.get("immediates") or []
    if imms and isinstance(imms[0], int) and not isinstance(imms[0], bool):
        return imms[0]
    return None


def _evaluate_run(instructions: list[dict[str, Any]]) -> Optional[Node]:
    """Return the expression on top of the stack after a straight-line run."""
    stack: list[Node] = []
    local_values: dict[int, Node] = {}

    def pop() -> Node:
        return stack.pop() if stack else UNKNOWN

    for ins in instructions:
        op = str(ins.get("opcode", ""))
        imm = _imm(ins)
        if op == "local.get" and imm is not None:
            stack.append(local_values.get(imm, ("local", imm)))
        elif op == "local.set" and imm is not None:
            local_values[imm] = pop()
        elif op == "local.tee" and imm is not None:
            value = pop()
            local_values[imm] = value
            stack.append(value)
        elif op == "i32.const":
            stack.append(("const", imm))
        elif op in _FETCH_WIDTH:
            stack.append(("load", op, pop()))
        elif op in _BINARY_OPS:
            right, left = pop(), pop()
            stack.append(("op", op, left, right))
        elif op in _UNARY_OPS:
            stack.append(("op", op, pop()))
        elif op in ("drop", "br_if"):
            pop()
        elif op == "global.get":
            stack.append(UNKNOWN)
        elif op == "nop":
            continue
        else:
            # Stack effect not modelled: nothing pushed earlier can be
            # attributed any more, but locals keep their values.
            stack.clear()
    return stack[-1] if stack else None


def _address_local(address: Node) -> Optional[int]:
    """The local an address is based on, allowing a constant displacement."""
    while address[0] == "op" and address[1] in ("i32.add", "i32.sub"):
        if address[3][0] == "const":
            address = address[2]
        elif address[1] == "i32.add" and address[2][0] == "const":
            address = address[3]
        else:
            return None
    return address[1] if address[0] == "local" else None


def _nodes(node: Node) -> Iterator[Node]:
    # Shared subtrees (a value read back from a local) are visited once, so
    # the walk stays linear in the length of the evaluated run.
    seen: set[int] = set()
    pending = [node]
    while pending:
        current = pending.pop()
        if id(current) in seen:
            continue
        seen.add(id(current))
        yield current
        if current[0] in ("op", "load"):
            pending.extend(part for part in current[2:] if isinstance(part, tuple))


def _contains(node: Node, wanted: Node) -> bool:
    return any(part is wanted for part in _nodes(node))


def _fetch_encoding(selector: Node, fetch: Node, counter: int) -> str:
    """Classify how the fetched value is decoded before dispatch.

    ``address-keyed`` when it is XORed with a value computed from the
    program counter, ``constant-xor`` when XORed with a constant, and
    ``plain`` otherwise.
    """
    encoding = "plain"
    for node in _nodes(selector):
        if node[0] != "op" or node[1] != "i32.xor":
            continue
        left, right = node[2], node[3]
        in_left, in_right = _contains(left, fetch), _contains(right, fetch)
        if in_left == in_right:
            continue
        key = right if in_left else left
        if any(part == ("local", counter) for part in _nodes(key)):
            return "address-keyed"
        if key[0] == "const":
            encoding = "constant-xor"
    return encoding


def _advanced_locals(instructions: list[dict[str, Any]], ops: list[str]) -> set[int]:
    """Locals written with their own value plus a small positive constant."""
    advanced: set[int] = set()
    for idx in range(len(ops) - 3):
        if (
            ops[idx] == "local.get"
            and ops[idx + 1] == "i32.const"
            and ops[idx + 2] == "i32.add"
            and ops[idx + 3] in ("local.set", "local.tee")
        ):
            local = _imm(instructions[idx])
            step = _imm(instructions[idx + 1])
            if (
                local is not None
                and local == _imm(instructions[idx + 3])
                and step is not None
                and 0 < step <= VM_MAX_STEP
            ):
                advanced.add(local)
    return advanced


def interpreter_profile(
    instructions: list[dict[str, Any]],
) -> Optional[dict[str, Any]]:
    """Measure the strongest bytecode dispatcher in one function, or None.

    A dispatcher with an address-keyed fetch outranks any plain one.
    """
    ops = [str(ins.get("opcode", "")) for ins in instructions]
    if "br_table" not in ops:
        return None
    best: Optional[dict[str, Any]] = None
    best_rank = (False, 0)
    advanced: Optional[set[int]] = None
    stack: list[str] = []
    run_start = 0
    for idx, op in enumerate(ops):
        if op == "br_table" and "loop" in stack:
            targets = instructions[idx].get("immediates") or []
            handlers = len(set(targets[:-1]))
            if handlers >= VM_MIN_HANDLERS_ENCODED:
                start = max(run_start, idx - VM_FETCH_WINDOW)
                selector = _evaluate_run(instructions[start:idx])
                if advanced is None:
                    advanced = _advanced_locals(instructions, ops)
                for node in _nodes(selector) if selector else ():
                    if node[0] != "load":
                        continue
                    counter = _address_local(node[2])
                    if counter is None or counter not in advanced:
                        continue
                    encoding = _fetch_encoding(selector, node, counter)
                    if encoding != "address-keyed" and handlers < VM_MIN_HANDLERS_PLAIN:
                        continue
                    rank = (encoding == "address-keyed", handlers)
                    if best is None or rank > best_rank:
                        best_rank = rank
                        best = {
                            "dispatch_offset": instructions[idx].get("offset"),
                            "handlers": handlers,
                            "opcode_width": _FETCH_WIDTH[node[1]],
                            "fetch_encoding": encoding,
                        }
                    break
        if op in _BLOCK_OPENERS:
            stack.append(op)
        elif op in ("end", "delegate") and stack:
            stack.pop()
        if op in _RUN_BREAKERS:
            run_start = idx + 1
    return best


def build_bytecode_vm_detection(
    functions: list[dict[str, Any]],
) -> Optional[dict[str, Any]]:
    """Assemble ``analysis.detections.bytecode_vm``; None when absent."""
    found: list[dict[str, Any]] = []
    for fn in functions:
        features = fn.get("features") or {}
        if not features.get("has_loop") or not features.get("br_table_count"):
            continue
        profile = interpreter_profile(fn.get("instructions") or [])
        if profile is not None:
            found.append({"function_index": fn.get("index"), **profile})
    if not found:
        return None
    encoded = [f for f in found if f["fetch_encoding"] == "address-keyed"]
    return {
        "detected": True,
        "confidence": "high" if encoded else "medium",
        "encoded_fetch": bool(encoded),
        "interpreter_count": len(found),
        # Encoded dispatchers first, so truncation never hides one.
        "interpreters": sorted(
            found, key=lambda f: (f["fetch_encoding"] != "address-keyed", -f["handlers"])
        )[:VM_REPORTED_FUNCTIONS],
    }

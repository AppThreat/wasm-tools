"""Library-first JSON-friendly API for WebAssembly parsing results."""

from __future__ import annotations

import hashlib
import json
from typing import Any, Optional

from .component import (
    detect_component,
    parse_component_bytes,
    parse_wit_name,
    suggested_wit_purl,
    wasi_variants_from_interfaces,
)
from .cfg import build_function_cfg
from .dwarf import (
    map_function_sources,
    parse_debug_info_units,
    parse_line_program,
)
from .customsections import name_precedence_names
from .features import build_features, evaluate_miner_heuristic
from .interpreter import build_bytecode_vm_detection
from .obfuscation import build_obfuscation_detection
from .demangle import demangle
from .provenance import build_provenance
from .graph import build_call_graph, merge_component_graphs, sample_paths
from .models import ObjdumpMode, ObjdumpOptions, ObjdumpState, SECTION_NAMES
from .parser import BinaryReader
from .strings import (
    DEFAULT_MAX_STRINGS,
    analyze_strings,
    extract_custom_strings,
    extract_strings,
)
from .visitor import BinaryReaderNop, BinaryReaderObjdumpPrepass


_HIGH_RISK_FINDING_WEIGHTS = {
    "WASM-CAP-001": 30,
    "WASM-CFG-002": 25,
    "WASM-DOS-003": 30,
    "WASM-LOOP-004": 15,
    "WASM-FMT-005": 10,
    "WASM-JSCFG-006": 20,
    "WASM-STR-007": 20,
    # Compatibility advisory, not an execution risk: keeps the risk score
    # unchanged when relaxed SIMD is present.
    "WASM-ISA-008": 0,
    # Structural advisory: numeric libraries can match the shape, so the
    # weight stays light.
    "WASM-MIN-009": 10,
    # Multi-signal obfuscation evidence; the score already gates firing.
    "WASM-OBF-010": 15,
    # Fires on a measured keyed opcode fetch, not on interpreters in general.
    "WASM-VM-011": 20,
}

# Machine-checkable evidence contract (docs/JSON_REFERENCE.md): every
# finding's evidence keys must stay inside this registry so the shapes
# consumers (blint, dep-scan) rely on remain small, named, and stable. A
# test enforces it against every emitted finding.
_FINDING_EVIDENCE_KEYS: dict[str, set[str]] = {
    "WASM-CAP-001": {"capabilities"},
    "WASM-CFG-002": {
        "indirect_call_ops",
        "table_mutation_ops",
        "dynamic_funcs",
        "table_mutation_funcs",
    },
    "WASM-DOS-003": {
        "memory_grow_ops",
        "loop_memory_grow_ops",
        "loop_memory_ops",
        "functions",
        "functions_truncated",
    },
    "WASM-LOOP-004": {"max_loop_depth"},
    "WASM-FMT-005": {"kind", "signals", "module_version"},
    "WASM-JSCFG-006": {
        "indirect_call_ops",
        "table_mutation_ops",
        "js_exposed_dynamic_funcs",
        "js_exposed_table_mutation_funcs",
        "paths_from_export",
    },
    "WASM-STR-007": {"signals", "counts", "samples"},
    "WASM-ISA-008": {"relaxed_opcode_count", "opcodes"},
    "WASM-MIN-009": {
        "f64_arith_ratio",
        "simd_ratio",
        "loop_function_ratio",
        "call_op_ratio",
        "branch_density",
        "exported_function_count",
        "mining_strings",
        "thresholds",
    },
    "WASM-OBF-010": {
        "score",
        "signals",
        "dispatcher_functions",
        "packed_segments",
        "duplicate_body_ratio",
        "median_function_instructions",
        "exported_function_count",
    },
    "WASM-VM-011": {
        "interpreters",
        "interpreter_count",
        "packed_segments",
    },
}

# Finding vocabulary contract: severities and confidences stay inside these
# sets so downstream converters (dep-scan's blint_convert) never meet a
# value they must silently remap.
_FINDING_SEVERITIES = {"critical", "high", "medium", "low", "info"}
_FINDING_CONFIDENCES = {"high", "medium", "low", "none"}

# Versioned consumer contract for machine consumers (cdxgen, blint): the
# documented top-level keys are stable within a major version, additive
# within a minor.
REPORT_CONTRACT = "wasm-tools/2"


def _tier_from_score(score: int) -> str:
    if score >= 70:
        return "high"
    if score >= 40:
        return "medium"
    if score > 0:
        return "low"
    return "none"


class _BinaryReaderJsonCollector(BinaryReaderNop):
    """Collect parser callbacks into a structured report dictionary."""

    def __init__(self, filename: str, state: ObjdumpState) -> None:
        """Initialize per-module collection state."""
        self.filename = filename
        self.objdump_state = state
        self.module_version: int | None = None
        self.offset = 0
        self.current_opcode: Any | None = None
        self.errors: list[str] = []
        self.sections: list[dict[str, Any]] = []
        self._functions: dict[int, dict[str, Any]] = {}
        self._current_function: dict[str, Any] | None = None
        self._pending_instruction: dict[str, Any] | None = None
        self.branch_hints: tuple[str, int | None] | None = None

    def begin_module(self, version: int) -> None:
        """Capture the module version from the binary header."""
        self.module_version = version

    def begin_section(self, section_index: int, section_code: int, size: int) -> None:
        """Record section metadata and byte offsets."""
        self.sections.append(
            {
                "index": section_index,
                "id": section_code,
                "name": SECTION_NAMES.get(section_code, "Unknown"),
                "size": size,
                "offset": self.offset,
            }
        )

    def begin_custom_section(
        self, section_index: int, size: int, section_name: str
    ) -> None:
        """Attach custom section names to the last-recorded section."""
        if self.sections:
            self.sections[-1]["name"] = section_name

    def on_branch_hints(self, info: dict[str, Any]) -> None:
        """Record the metadata.code.branch_hint custom section summary."""
        self.branch_hints = info

    def on_dylink_section(self, info: dict[str, Any]) -> None:
        """Record emscripten dylink.0 / legacy dylink metadata."""
        self.objdump_state.dylink = info

    def on_linking_section(self, info: dict[str, Any]) -> None:
        """Record the LLVM/lld linking custom section (symbol table)."""
        self.objdump_state.linking = info

    def on_component_type_section(self, info: dict[str, Any]) -> None:
        """Record the component-type custom section summary."""
        self.objdump_state.component_type = info

    def on_core_coredump(self) -> None:
        """Record presence of the coredump convention custom section."""
        self.objdump_state.coredump = True

    def begin_function_body(self, index: int, size: int) -> None:
        """Start collecting instructions for a function body."""
        self._current_function = {
            "index": index,
            "name": self.objdump_state.function_names.get(index, ""),
            "signature_index": self.objdump_state.function_types.get(index),
            "offset": self.offset,
            "body_offset": getattr(self, "function_body_offset", None),
            "body_size": size,
            "instructions": [],
        }
        self._functions[index] = self._current_function

    def on_local_decl(self, func_idx: int, decl_index: int, count: int, ltype: str) -> None:
        """Record one local declaration group for the active function."""
        if self._current_function is not None and int(func_idx) == int(
            self._current_function.get("index", -1)
        ):
            self._current_function.setdefault("local_decls", []).append(
                [int(count), str(ltype)]
            )

    def end_function_body(self, index: int) -> None:
        """Close function collection and flush unfinished instruction records."""
        if self._pending_instruction and self._current_function:
            self._pending_instruction["decode_incomplete"] = True
            self._current_function["instructions"].append(self._pending_instruction)
            self._pending_instruction = None
        self._current_function = None

    def on_opcode(self, opcode: Any) -> None:
        """Create a pending instruction that later callbacks will complete."""
        self.current_opcode = opcode
        self._pending_instruction = {
            "offset": self.offset,
            "opcode": getattr(opcode, "name", "unknown"),
            "immediates": [],
        }

    def on_opcode_bare(self) -> None:
        """Finalize an opcode that has no immediate operands."""
        self._finalize_instruction()

    def on_end_expr(self) -> None:
        """Finalize an `end` opcode that closes an expression."""
        self._finalize_instruction()

    def on_opcode_block_sig(self, sig: int, ref_type=None) -> None:
        """Finalize block-like opcodes with signature immediates. A block
        that yields a reference type also records its name in
        ``block_type``, since the integer alone cannot carry the heap type."""
        if ref_type is not None and self._pending_instruction is not None:
            self._pending_instruction["block_type"] = str(ref_type)
        self._append_immediates(sig)

    def on_opcode_index(self, idx: int) -> None:
        """Finalize index-based opcodes."""
        self._append_immediates(idx)

    def on_opcode_uint32(self, val: int) -> None:
        """Finalize opcodes with one 32-bit integer immediate."""
        self._append_immediates(val)

    def on_opcode_uint64(self, val: int) -> None:
        """Finalize opcodes with one 64-bit integer immediate."""
        self._append_immediates(val)

    def on_opcode_f32(self, val: float) -> None:
        """Finalize opcodes with one 32-bit float immediate."""
        self._append_immediates(val)

    def on_opcode_f64(self, val: float) -> None:
        """Finalize opcodes with one 64-bit float immediate."""
        self._append_immediates(val)

    def on_opcode_br_table(self, targets: list[int], default: int) -> None:
        """Record br_table immediates (target list then the default label)."""
        if self._pending_instruction is None:
            return
        self._pending_instruction["immediates"].extend(
            [int(v) for v in targets] + [int(default)]
        )
        self._finalize_instruction()

    def on_opcode_uint32_uint32(self, v1: int, v2: int) -> None:
        """Finalize opcodes with two integer immediates."""
        self._append_immediates(v1, v2)

    def on_call_indirect_expr(self, sig: int, tab: int) -> None:
        """Finalize call_indirect with signature and table indices."""
        self._append_immediates(sig, tab)

    def on_error(self, message: str) -> None:
        """Capture parser errors for programmatic callers."""
        self.errors.append(message)

    def on_opcode_select_t(self, types: list) -> None:
        """Record typed select's valtype vector."""
        if self._pending_instruction is None:
            return
        self._pending_instruction["immediates"].extend([str(t) for t in types])
        self._finalize_instruction()

    def on_opcode_heap_type(self, ht: str) -> None:
        """Record heap-type immediates (ref.cast, ref.test, call_ref)."""
        if self._pending_instruction is None:
            return
        self._pending_instruction["immediates"].append(str(ht))
        self._finalize_instruction()

    def on_opcode_v128(self, raw: bytes) -> None:
        """Record v128.const's 16 raw bytes."""
        if self._pending_instruction is None:
            return
        self._pending_instruction["immediates"] = list(raw)
        self._finalize_instruction()

    def on_opcode_v128_shuffle(self, lanes: list) -> None:
        """Record v128.shuffle's 16 lane indices."""
        if self._pending_instruction is None:
            return
        self._pending_instruction["immediates"].extend(int(v) for v in lanes)
        self._finalize_instruction()

    def on_opcode_br_on_cast(self, flags: int, label: int, ht1: str, ht2: str) -> None:
        """Record br_on_cast's flags, label, and heap types."""
        if self._pending_instruction is None:
            return
        self._pending_instruction["immediates"].extend(
            [int(flags), int(label), str(ht1), str(ht2)]
        )
        self._finalize_instruction()

    def on_opcode_try_table(self, sig: int, catches: list, ref_type=None) -> None:
        """Record try_table's block signature and catch clauses."""
        if self._pending_instruction is None:
            return
        if ref_type is not None:
            self._pending_instruction["block_type"] = str(ref_type)
        recorded: list = [int(sig)]
        for clause in catches:
            recorded.extend(int(v) for v in clause)
        self._pending_instruction["immediates"] = recorded
        self._pending_instruction["catches"] = [
            [int(v) for v in clause] for clause in catches
        ]
        self._finalize_instruction()

    def on_opcode_memarg(self, align: int, mem_offset: int, mem_idx=None) -> None:
        """Record memarg immediates, including an explicit memory index."""
        if self._pending_instruction is None:
            return
        immediates = self._pending_instruction["immediates"]
        if mem_idx is not None:
            immediates.append(int(mem_idx))
        immediates.extend([int(align), int(mem_offset)])
        self._finalize_instruction()

    def on_opcode_lane_idx(self, lane: int) -> None:
        """Finalize lane-index SIMD opcodes."""
        self._append_immediates(lane)

    def on_opcode_memarg_lane(
        self, align: int, mem_offset: int, lane: int, mem_idx=None
    ) -> None:
        """Record v128 lane-access immediates: the memory index when explicit
        (as for plain memargs), then align, offset and lane."""
        if mem_idx is not None:
            self._append_immediates(int(mem_idx), int(align), int(mem_offset), int(lane))
        else:
            self._append_immediates(int(align), int(mem_offset), int(lane))

    def _append_immediates(self, *values: Any) -> None:
        """Append immediate values and finalize the current instruction."""
        if self._pending_instruction is None:
            return
        self._pending_instruction["immediates"].extend(values)
        self._finalize_instruction()

    def _finalize_instruction(self) -> None:
        """Add the pending instruction to the active function."""
        if self._pending_instruction and self._current_function:
            self._current_function["instructions"].append(self._pending_instruction)
        self._pending_instruction = None

    def build_report(
        self,
        strings_min_len: int = 5,
        include_strings: bool = True,
        include_call_graph: bool = True,
        max_instructions_per_function: int | None = None,
        instruction_budget: int | None = None,
        include_instructions: bool = True,
        include_demangled: bool = True,
        include_features: bool = True,
        include_cfg: bool = False,
    ) -> dict[str, Any]:
        """Build the final JSON-ready report for this module.

        ``strings_min_len`` controls extraction (the CLI flag must reach this
        call or short strings can never surface); ``include_strings`` and
        ``include_call_graph`` let consumers opt out of the heavier derived
        blocks. ``max_instructions_per_function`` caps every function's
        emitted instruction stream and ``instruction_budget`` shares a total
        budget across functions with max-min fair shares; both default to
        None (unbounded, the historical behavior). Trimming runs after
        analysis so findings and profiles always describe the full bodies,
        and ``instruction_count`` keeps the pre-trim value.
        ``include_instructions=False`` drops emitted instruction streams
        entirely (``instructions_omitted`` marks each function) while
        analysis, the call graph, and counts still describe the full decode.
        """
        functions = [self._functions[idx] for idx in sorted(self._functions)]
        for fn in functions:
            fn["instruction_count"] = len(fn["instructions"])

        state = self.objdump_state

        # Name precedence: the name section wins; linking symbol names fill
        # the gaps for object-file wasm built without a name section.
        linking_function_names = name_precedence_names(state.linking)
        function_names = {**linking_function_names, **state.function_names}
        for fn in functions:
            if not fn.get("name") and fn["index"] in linking_function_names:
                fn["name"] = linking_function_names[fn["index"]]

        types = [
            {
                "index": i,
                "kind": t.kind,
                "params": list(t.params),
                "results": list(t.results),
            }
            for i, t in enumerate(state.types)
            if t is not None
        ]

        imports = []
        for imp in state.imports:
            if imp is None:
                continue
            rec: dict[str, Any] = {
                "index": imp.index,
                "module": imp.module,
                "name": imp.name,
                "kind": imp.kind,
            }
            if imp.kind == "func":
                rec["type_index"] = imp.type_index
            elif imp.kind == "table":
                rec["ref_type"] = imp.table_ref_type
                if imp.table_limits:
                    rec["limits"] = self._limits_dict(imp.table_limits)
            elif imp.kind == "memory":
                if imp.mem_limits:
                    rec["limits"] = self._limits_dict(imp.mem_limits)
            elif imp.kind == "global":
                rec["valtype"] = imp.global_valtype
                rec["mutable"] = imp.global_mutable
            elif imp.kind == "tag":
                rec["type_index"] = imp.tag_type_index
            imports.append(rec)

        exports = [
            {
                "index": exp.index,
                "name": exp.name,
                "kind": exp.kind,
                "ref_index": exp.ref_index,
            }
            for exp in state.exports
            if exp is not None
        ]

        globals_ = [
            {
                "index": g.index,
                "valtype": g.valtype,
                "mutable": g.mutable,
                "init": g.init_expr,
            }
            for g in state.globals
            if g is not None
        ]

        tables = [
            {
                "index": t.index,
                "ref_type": t.ref_type,
                "limits": self._limits_dict(t.limits),
            }
            for t in state.tables
            if t is not None
        ]

        memories = [
            {
                "index": m.index,
                "limits": self._limits_dict(m.limits),
            }
            for m in state.memories
            if m is not None
        ]

        data_segments = []
        for d in state.data_segments:
            if d is None:
                continue
            entry = {
                "index": d.index,
                "mode": d.mode,
                "memory_index": d.memory_index,
                "offset": d.offset_expr,
                "offset_value": d.offset_value,
                "size": d.size,
            }
            if d.data:
                # Segment-level entropy for packing analysis; computed here
                # so every consumer sees it without re-reading bytes.
                entry["entropy"] = _segment_entropy(d.data)
            data_segments.append(entry)

        elements = [
            {
                "index": e.index,
                "mode": e.mode,
                "ref_type": e.ref_type,
                "table_index": e.table_index,
                "offset": e.offset_expr,
                "count": e.count,
                "func_indices": list(e.func_indices),
            }
            for e in state.elements
            if e is not None
        ]

        tags = [
            {"index": tg.index, "type_index": tg.type_index}
            for tg in state.tags
            if tg is not None
        ]

        segments = [
            (d.index, d.offset_value, d.data)
            for d in state.data_segments
            if d is not None
        ]
        if include_strings:
            strings, strings_truncated = extract_strings(
                segments, min_len=strings_min_len
            )
            # Secret/IoC detection stays data-segment only (the finding wording
            # promises that provenance); .debug_str hits are reported for the
            # analyst without feeding the detection heuristics.
            strings_detection = analyze_strings(strings)
            if state.debug_str_payload:
                debug_strings, debug_truncated = extract_custom_strings(
                    [("custom:.debug_str", state.debug_str_payload)],
                    min_len=strings_min_len,
                )
                strings.extend(debug_strings)
                strings_truncated = strings_truncated or debug_truncated
        else:
            strings, strings_truncated = [], False
            strings_detection = {
                "detected": False,
                "signals": [],
                "counts": {},
                "samples": {},
                "string_count": 0,
            }
        toolchain = self._build_toolchain()
        call_graph = None
        if include_call_graph:
            call_graph = build_call_graph(
                functions=functions,
                imports=imports,
                exports=exports,
                elements=elements,
                function_names=function_names,
                start_function=state.start_function,
            )

        analysis = self._build_analysis(
            functions=functions,
            types=types,
            imports=imports,
            exports=exports,
            data_segments=data_segments,
            sections=self.sections,
            module_version=self.module_version,
            start_function=state.start_function,
            errors=self.errors,
            strings_detection=strings_detection,
            call_graph=call_graph,
            memories=memories,
            strings_list=strings,
            include_features=include_features,
            segment_payloads=segments,
        )

        if include_demangled:
            for fn in functions:
                name = str(fn.get("name", ""))
                if name:
                    demangled = demangle(name)
                    if demangled != name:
                        fn["demangled_name"] = demangled
            for exp in exports:
                name = str(exp.get("name", ""))
                if name:
                    demangled = demangle(name)
                    if demangled != name:
                        exp["demangled_name"] = demangled
            if call_graph is not None:
                for node in call_graph.get("nodes", []):
                    name = str(node.get("name", ""))
                    if name:
                        demangled = demangle(name)
                        if demangled != name:
                            node["demangled_name"] = demangled

        # Trim after analysis: findings, profiles, and the call graph must
        # always describe the full bodies even when emission is budgeted.
        truncation = _budget_functions(
            functions,
            instruction_budget,
            max_instructions_per_function,
        )
        # DWARF phase 1: function-level source mapping from .debug_line.
        # Wasm DWARF addresses are code-section-relative; the function's
        # code-relative address is its file offset minus the code section's
        # file offset. No rows or no coverage means no mapping is emitted.
        debug_payloads = state.debug_payloads
        line_payload = debug_payloads.get(".debug_line")
        if line_payload:
            line_table = parse_line_program(
                line_payload,
                debug_payloads.get(".debug_line_str"),
                state.debug_str_payload,
            )
            if line_table and line_table.get("rows"):
                code_section_offset = next(
                    (
                        int(sec.get("offset", 0))
                        for sec in self.sections
                        if int(sec.get("id", -1)) == 10
                    ),
                    0,
                )
                # DW_AT_low_pc and the line rows name the body start (the
                # locals vector after the body size), relative to the code
                # section payload.
                addresses = [
                    (int(fn["index"]), int(fn["body_offset"]) - code_section_offset)
                    for fn in functions
                    if isinstance(fn.get("index"), int) and isinstance(fn.get("body_offset"), int)
                ]
                sources = map_function_sources(line_table, addresses)
                for fn in functions:
                    source = sources.get(int(fn.get("index", -1)))
                    if source is not None:
                        fn["source"] = source
            info_payload = debug_payloads.get(".debug_info")
            if info_payload:
                units = parse_debug_info_units(info_payload)
                if units:
                    toolchain = dict(toolchain)
                    toolchain["compilation_units"] = units

        if include_cfg and include_instructions:
            # CFGs need the instruction streams; with instruction emission
            # off the block structure is not recoverable from the report.
            for fn in functions:
                fn["cfg"] = build_function_cfg(fn.get("instructions") or [])
        if not include_instructions:
            _strip_instruction_streams(functions)

        report = {
            "file": self.filename,
            "module_version": self.module_version,
            "is_component": False,
            "report_contract": REPORT_CONTRACT,
            "section_count": len(self.sections),
            "sections": self.sections,
            "function_count": len(functions),
            "functions": functions,
            "types": types,
            "imports": imports,
            "exports": exports,
            "globals": globals_,
            "tables": tables,
            "memories": memories,
            "data_segments": data_segments,
            "elements": elements,
            "tags": tags,
            "strings": strings,
            "strings_truncated": strings_truncated,
            "call_graph": {
                k: v for k, v in call_graph.items() if not k.startswith("_")
            }
            if call_graph is not None
            else {},
            "toolchain": toolchain,
            "start_function": state.start_function,
            "analysis": analysis,
            "errors": self.errors,
        }
        # Well-known custom sections are reported only when present, so
        # modules without them keep the historical report shape.
        if state.dylink is not None:
            report["dylink"] = state.dylink
        if state.linking is not None:
            linking_block = dict(state.linking)
            em_js_segments = sum(
                1
                for name in linking_block.get("segment_names", [])
                if name == "__em_js"
            )
            if em_js_segments:
                linking_block["em_js_segments"] = em_js_segments
            report["linking"] = linking_block
        if state.branch_hints is not None:
            report["branch_hints"] = state.branch_hints
        if state.component_type is not None:
            report["component_type"] = state.component_type
        if state.coredump:
            report["coredump"] = True
        if truncation is not None:
            report["truncation"] = truncation
        return report

    @staticmethod
    def _limits_dict(limits: Any) -> dict[str, Any]:
        return {
            "min": limits.minimum,
            "max": limits.maximum,
            "is_64": limits.is_64,
            "shared": limits.shared,
            "page_size_log2": limits.page_size_log2,
        }

    def _build_toolchain(self) -> dict[str, Any]:
        """Build the toolchain fingerprint block from custom sections."""
        producers = self.objdump_state.producers
        target_features = self.objdump_state.target_features
        return {
            "languages": [n for n, _ in producers.get("language", [])],
            "processed_by": [
                {"name": n, "version": v} for n, v in producers.get("processed-by", [])
            ],
            "sdks": [
                {"name": n, "version": v} for n, v in producers.get("sdk", [])
            ],
            "target_features": [
                {"enabled": enabled, "name": name} for enabled, name in target_features
            ],
        }

    def _build_analysis(
        self,
        functions: list[dict[str, Any]],
        types: list[dict[str, Any]],
        imports: list[dict[str, Any]],
        exports: list[dict[str, Any]],
        data_segments: list[dict[str, Any]],
        sections: list[dict[str, Any]],
        module_version: int | None,
        start_function: int | None,
        errors: list[str],
        strings_detection: dict[str, Any] | None = None,
        call_graph: dict[str, Any] | None = None,
        component_info: dict[str, Any] | None = None,
        memories: list[dict[str, Any]] | None = None,
        strings_list: list[dict[str, Any]] | None = None,
        include_features: bool = True,
        segment_payloads: list[tuple[int, bytes]] | None = None,
    ) -> dict[str, Any]:
        op_counts: dict[str, int] = {}
        loop_max_depth = 0
        loop_memory_ops = 0
        loop_branch_ops = 0
        indirect_call_ops = 0
        table_mutation_ops = 0
        callsite_conversion_ops = 0
        call_ref_unguarded_ops = 0
        memory_grow_ops = 0
        loop_memory_grow_ops = 0
        bulk_memory_ops = 0
        memory_access_ops = 0
        unknown_opcode_count = 0
        unknown_opcodes: set[str] = set()
        dynamic_funcs: set[int] = set()
        table_mutation_funcs: set[int] = set()
        loop_memory_funcs: set[int] = set()
        loop_grow_funcs: set[int] = set()
        js_calling_funcs: set[int] = set()

        # `try` is the legacy exception block opener and `delegate` closes it
        # without an `end`, so both need explicit handling to keep the block
        # stack honest in binaries from older toolchains.
        block_openers = {"block", "loop", "if", "try_table", "try"}
        table_mutators = {
            "table.set",
            "table.grow",
            "table.fill",
            "table.copy",
            "table.init",
            "elem.drop",
        }
        bulk_memory = {"memory.init", "memory.copy", "memory.fill", "data.drop"}
        call_ops = {
            "call",
            "return_call",
            "call_indirect",
            "return_call_indirect",
            "call_ref",
            "return_call_ref",
        }
        call_ref_ops = {"call_ref", "return_call_ref"}
        js_import_indices = {
            int(imp.get("index", -1))
            for imp in imports
            if str(imp.get("kind", "")) == "func" and self._is_js_related_import(imp)
        }
        imported_function_count = self.objdump_state.imported_function_count
        simd_prefixes = (
            "v128.",
            "i8x16.",
            "i16x8.",
            "i32x4.",
            "i64x2.",
            "f32x4.",
            "f64x2.",
            "f16x8.",
        )
        exception_ops = {
            "try_table",
            "throw",
            "throw_ref",
            "try",
            "catch",
            "catch_all",
            "rethrow",
            "delegate",
        }
        gc_ops = {
            "ref.eq",
            "any.convert_extern",
            "extern.convert_any",
            "br_on_cast",
            "br_on_cast_fail",
        }

        for fn in functions:
            active_loops = 0
            block_stack: list[str] = []
            instructions = fn.get("instructions", [])
            fn_max_loop_depth = 0
            fn_features = {
                "has_loop": False,
                "max_loop_depth": 0,
                "has_direct_call": False,
                "has_indirect_call": False,
                "has_call_ref": False,
                "has_tail_call": False,
                "has_table_mutation": False,
                "has_memory_grow": False,
                "has_bulk_memory": False,
                "has_simd": False,
                "has_atomics": False,
                "has_exceptions": False,
                "has_gc_ops": False,
                "calls_imported_functions": False,
                "imported_callees": 0,
            }
            imported_callees: set[int] = set()
            fn_mnemonics: list[str] = []
            fn_max_br_table_in_loop = 0
            fn_br_table_count = 0
            fn_br_if_count = 0
            fn_const_predicate_br = 0
            for ins_idx, ins in enumerate(instructions):
                op = ins.get("opcode", "")
                op_counts[op] = op_counts.get(op, 0) + 1
                fn_mnemonics.append(op)

                if op.startswith("unknown_"):
                    unknown_opcode_count += 1
                    unknown_opcodes.add(op)

                if op in block_openers:
                    block_stack.append(op)
                    if op == "loop":
                        active_loops += 1
                        fn_max_loop_depth = max(fn_max_loop_depth, active_loops)
                        loop_max_depth = max(loop_max_depth, active_loops)
                elif op == "end" and block_stack:
                    if block_stack.pop() == "loop":
                        active_loops = max(0, active_loops - 1)
                elif op == "delegate" and block_stack:
                    block_stack.pop()

                if op == "loop":
                    fn_features["has_loop"] = True
                if op == "br_table":
                    fn_br_table_count += 1
                    if active_loops > 0:
                        targets = len(ins.get("immediates") or [])
                        fn_max_br_table_in_loop = max(
                            fn_max_br_table_in_loop, targets
                        )
                if op == "br_if":
                    fn_br_if_count += 1
                    nearby = instructions[max(0, ins_idx - 3) : ins_idx]
                    if any(
                        str(nearby_ins.get("opcode", "")) == "i32.const"
                        for nearby_ins in nearby
                    ):
                        fn_const_predicate_br += 1
                if op in {"call", "return_call"}:
                    fn_features["has_direct_call"] = True
                    if op == "return_call":
                        fn_features["has_tail_call"] = True
                    if op == "call" and ins.get("immediates"):
                        target = ins["immediates"][0]
                        if isinstance(target, int) and target < imported_function_count:
                            fn_features["calls_imported_functions"] = True
                            imported_callees.add(target)
                if op in {"call_indirect", "return_call_indirect"}:
                    fn_features["has_indirect_call"] = True
                    fn_features["has_tail_call"] = fn_features["has_tail_call"] or (
                        op == "return_call_indirect"
                    )
                if op in call_ref_ops:
                    fn_features["has_call_ref"] = True
                if op in table_mutators:
                    fn_features["has_table_mutation"] = True
                if op == "memory.grow":
                    fn_features["has_memory_grow"] = True
                if op in bulk_memory:
                    fn_features["has_bulk_memory"] = True
                if op.startswith(simd_prefixes):
                    fn_features["has_simd"] = True
                if op.startswith(
                    ("memory.atomic.", "i32.atomic.", "i64.atomic.")
                ) or op == "atomic.fence":
                    fn_features["has_atomics"] = True
                if op in exception_ops:
                    fn_features["has_exceptions"] = True
                if op.startswith(("struct.", "array.", "ref.i31", "i31.get")) or op in gc_ops:
                    fn_features["has_gc_ops"] = True

                is_memory_access = (
                    op.startswith("i32.load")
                    or op.startswith("i64.load")
                    or op.startswith("f32.load")
                    or op.startswith("f64.load")
                    or op.startswith("v128.load")
                    or op.startswith("i32.store")
                    or op.startswith("i64.store")
                    or op.startswith("f32.store")
                    or op.startswith("f64.store")
                    or op.startswith("v128.store")
                    or op.startswith("memory.")
                )
                if is_memory_access:
                    memory_access_ops += 1
                    if active_loops > 0:
                        loop_memory_ops += 1
                        loop_memory_funcs.add(fn.get("index", -1))

                if op in {"br", "br_if", "br_table"} and active_loops > 0:
                    loop_branch_ops += 1

                if op == "memory.grow":
                    memory_grow_ops += 1
                    if active_loops > 0:
                        loop_memory_grow_ops += 1
                        loop_grow_funcs.add(fn.get("index", -1))

                if op in bulk_memory:
                    bulk_memory_ops += 1

                if op in {
                    "call_indirect",
                    "return_call_indirect",
                    "call_ref",
                    "return_call_ref",
                }:
                    indirect_call_ops += 1
                    dynamic_funcs.add(fn.get("index", -1))

                if op in call_ops:
                    nearby = instructions[max(0, ins_idx - 3) : ins_idx]
                    callsite_conversion_ops += sum(
                        1
                        for nearby_ins in nearby
                        if self._is_conversion_opcode(str(nearby_ins.get("opcode", "")))
                    )

                if op in call_ref_ops:
                    nearby = instructions[max(0, ins_idx - 3) : ins_idx]
                    if not any(
                        self._is_call_ref_guard_opcode(
                            str(nearby_ins.get("opcode", ""))
                        )
                        for nearby_ins in nearby
                    ):
                        call_ref_unguarded_ops += 1

                if op in {"call", "return_call"} and ins.get("immediates"):
                    target = ins["immediates"][0]
                    if isinstance(target, int) and target in js_import_indices:
                        js_calling_funcs.add(fn.get("index", -1))

                if op in table_mutators:
                    table_mutation_ops += 1
                    table_mutation_funcs.add(fn.get("index", -1))

            fn_features["max_loop_depth"] = fn_max_loop_depth
            fn_features["instruction_count"] = len(instructions)
            fn_features["imported_callees"] = len(imported_callees)
            fn_features["max_br_table_targets_in_loop"] = fn_max_br_table_in_loop
            fn_features["br_table_count"] = fn_br_table_count
            fn_features["const_branch_density"] = (
                round(fn_const_predicate_br / fn_br_if_count, 4)
                if fn_br_if_count
                else 0.0
            )
            # body_hash covers the mnemonic sequence only (immediates
            # excluded), so two functions with the same instruction shape
            # hash identically regardless of constant values.
            fn_features["body_hash"] = (
                "sha256:"
                + hashlib.sha256(" ".join(fn_mnemonics).encode("utf-8")).hexdigest()
            )
            fn["features"] = fn_features

        capabilities = sorted(
            self._capabilities_from_imports(imports)
            | self._capabilities_from_opcodes(
                op_counts,
                memories if memories is not None else [],
                imports=imports,
                types=types,
            )
        )
        if any(
            int(sec.get("id", -1)) == 0
            and str(sec.get("name", "")) == "metadata.code.branch_hint"
            for sec in sections
        ):
            capabilities.append("isa.branch-hints")
        wasi_detection = self._wasi_signals_from_imports(imports, component_info)
        js_interface_detection = self._js_interface_signals(
            imports=imports,
            exports=exports,
            types=types,
            functions=functions,
            start_function=start_function,
        )
        format_detection = self._format_signals(
            module_version=module_version,
            sections=sections,
            errors=errors,
            component_info=component_info,
        )
        exported_func_indices = {
            int(exp.get("ref_index", -1))
            for exp in exports
            if str(exp.get("kind", "")) == "func"
        }
        js_exposed_function_indices = set(js_calling_funcs)
        js_exposed_function_indices.update(i for i in exported_func_indices if i >= 0)
        if isinstance(start_function, int) and start_function >= 0:
            js_exposed_function_indices.add(start_function)
        js_dynamic_funcs = dynamic_funcs.intersection(js_exposed_function_indices)
        js_table_mutation_funcs = table_mutation_funcs.intersection(
            js_exposed_function_indices
        )
        paths_from_export: list[list[int]] = []
        if call_graph and js_dynamic_funcs:
            paths_from_export = sample_paths(
                call_graph, sorted(i for i in js_dynamic_funcs if i >= 0)
            )
        features_block = (
            build_features(functions, imports, exports, self.sections)
            if include_features
            else None
        )
        custom_names = {
            str(sec.get("name", ""))
            for sec in sections
            if int(sec.get("id", -1)) == 0
        }
        obfuscation_detection = build_obfuscation_detection(
            functions=functions,
            exports=exports,
            data_segments=data_segments,
            segment_payloads=segment_payloads or [],
            dylink=self.objdump_state.dylink,
            custom_section_names=custom_names,
            has_name_section=bool(self.objdump_state.function_names),
        )
        bytecode_vm_detection = build_bytecode_vm_detection(functions)
        if bytecode_vm_detection is not None:
            capabilities = sorted({*capabilities, "vm.bytecode-interpreter"})
        findings = self._build_findings(
            capabilities=capabilities,
            memory_grow_ops=memory_grow_ops,
            bulk_memory_ops=bulk_memory_ops,
            memory_access_ops=memory_access_ops,
            loop_max_depth=loop_max_depth,
            loop_memory_ops=loop_memory_ops,
            loop_branch_ops=loop_branch_ops,
            loop_memory_grow_ops=loop_memory_grow_ops,
            loop_grow_funcs=loop_grow_funcs,
            indirect_call_ops=indirect_call_ops,
            table_mutation_ops=table_mutation_ops,
            dynamic_funcs=dynamic_funcs,
            table_mutation_funcs=table_mutation_funcs,
            loop_memory_funcs=loop_memory_funcs,
            format_detection=format_detection,
            js_interface_detection=js_interface_detection,
            js_exposed_dynamic_funcs=js_dynamic_funcs,
            js_exposed_table_mutation_funcs=js_table_mutation_funcs,
            strings_detection=strings_detection,
            paths_from_export=paths_from_export,
            relaxed_opcode_counts={
                op: cnt for op, cnt in op_counts.items() if ".relaxed_" in op
            },
            features_block=features_block,
            obfuscation_detection=obfuscation_detection,
            bytecode_vm_detection=bytecode_vm_detection,
        )

        cap_risk = {
            "fs.path": 10,
            "fs.io": 8,
            "network": 12,
            "process.terminate": 8,
            "crypto.random": 2,
            "clock.high_res": 4,
            "host.logging": 2,
            "host.memory": 3,
            "host.table": 3,
            "host.global": 2,
            "host.tag": 2,
            "js.host": 6,
            "js-strings": 6,
        }
        capability_score = sum(cap_risk.get(cap, 0) for cap in capabilities)
        findings_score = sum(
            _HIGH_RISK_FINDING_WEIGHTS.get(f["id"], 5) for f in findings
        )
        risk_score = min(100, capability_score + findings_score)

        control_flow_profile: dict[str, Any] = {
            "indirect_call_ops": indirect_call_ops,
            "table_mutation_ops": table_mutation_ops,
            "callsite_conversion_ops": callsite_conversion_ops,
            "call_ref_unguarded_ops": call_ref_unguarded_ops,
        }
        if call_graph is not None:
            reachability = call_graph.get("reachability", {})
            control_flow_profile["export_reachable_functions"] = reachability.get(
                "reachable_count", 0
            )
            control_flow_profile["unreachable_functions"] = reachability.get(
                "unreachable_count", 0
            )

        detections: dict[str, Any] = {
            "wasi": wasi_detection,
            "js_interface": js_interface_detection,
            "format": format_detection,
        }
        if strings_detection is not None:
            detections["strings"] = strings_detection
        if obfuscation_detection is not None:
            detections["obfuscation"] = obfuscation_detection
        if bytecode_vm_detection is not None:
            detections["bytecode_vm"] = bytecode_vm_detection

        return {
            "summary": {
                "risk_score": risk_score,
                "risk_tier": _tier_from_score(risk_score),
                "finding_count": len(findings),
                "unknown_opcode_count": unknown_opcode_count,
                "unknown_opcodes": sorted(unknown_opcodes),
            },
            "detections": detections,
            "capabilities": capabilities,
            "profiles": {
                "memory": {
                    "memory_access_ops": memory_access_ops,
                    "memory_grow_ops": memory_grow_ops,
                    "loop_memory_grow_ops": loop_memory_grow_ops,
                    "bulk_memory_ops": bulk_memory_ops,
                    "data_segment_total_bytes": sum(
                        ds.get("size", 0) for ds in data_segments
                    ),
                },
                "control_flow": control_flow_profile,
                "compute": {
                    "max_loop_depth": loop_max_depth,
                    "loop_memory_ops": loop_memory_ops,
                    "loop_branch_ops": loop_branch_ops,
                },
            },
            "findings": findings,
            **({"features": features_block} if features_block is not None else {}),
            "dependency_hints": self._dependency_hints(
                imports, exports, component_info
            ),
            "provenance": build_provenance(
                toolchain=self._build_toolchain(),
                imports=imports,
                exports=exports,
                function_names=[
                    str(fn.get("name", "")) for fn in functions if fn.get("name")
                ],
                strings=[
                    str(s.get("value", "")) for s in (strings_list or [])
                ],
                debug_str=self.objdump_state.debug_str_payload,
                dylink=self.objdump_state.dylink,
                has_name_section=bool(self.objdump_state.function_names),
            ),
        }

    def _dependency_hints(
        self,
        imports: list[dict[str, Any]],
        exports: list[dict[str, Any]],
        component_info: dict[str, Any] | None = None,
    ) -> list[dict[str, Any]]:
        """Evidence-first framework and interface hints, never version guesses.

        Core-module imports carry no versions in the binary, so a hint only
        claims a version when a producers entry or a WIT interface name
        states one. Each hint names its evidence so consumers can audit the
        claim instead of trusting the label.
        """
        hints: list[dict[str, Any]] = []

        def add(hint: str, evidence: list[str], confidence: str) -> None:
            hints.append(
                {"hint": hint, "evidence": "; ".join(evidence), "confidence": confidence}
            )

        producers = self.objdump_state.producers
        processed_by = {
            name: version for name, version in producers.get("processed-by", [])
        }
        languages = {name for name, _ in producers.get("language", [])}
        export_names = [str(exp.get("name", "")) for exp in exports]
        import_modules = [str(imp.get("module", "")) for imp in imports]

        if "wasm-bindgen" in processed_by:
            add(
                "wasm-bindgen",
                [f"producers.processed_by[wasm-bindgen]={processed_by['wasm-bindgen']}"],
                "high",
            )
        else:
            wbg_exports = [n for n in export_names if n.startswith("__wbindgen")]
            wbg_imports = [m for m in import_modules if m in {"wbg", "js"}]
            if wbg_exports or wbg_imports:
                evidence = []
                if wbg_exports:
                    evidence.append(f"{len(wbg_exports)} __wbindgen_* exports")
                if wbg_imports:
                    evidence.append(
                        f"{len(wbg_imports)} imports from module {wbg_imports[0]}"
                    )
                add("wasm-bindgen", evidence, "medium")

        emscripten_imports = [
            imp
            for imp in imports
            if "emscripten" in str(imp.get("name", ""))
            or "invoke_" in str(imp.get("name", ""))
        ]
        if emscripten_imports:
            add(
                "emscripten",
                [f"{len(emscripten_imports)} emscripten-glue imports"],
                "medium",
            )

        if any(m == "wasi_snapshot_preview1" for m in import_modules):
            wasi_count = sum(1 for m in import_modules if m == "wasi_snapshot_preview1")
            add(
                "wasi-preview1",
                [f"imports module wasi_snapshot_preview1 ({wasi_count} functions)"],
                "high",
            )

        if "rustc" in processed_by or "Rust" in languages:
            evidence = []
            if "rustc" in processed_by:
                evidence.append(f"producers.processed_by[rustc]={processed_by['rustc']}")
            if "Rust" in languages:
                evidence.append("producers.language[Rust]")
            add("rustc", evidence, "high")
        if "clang" in processed_by or languages & {"C", "C++"}:
            evidence = []
            if "clang" in processed_by:
                evidence.append(f"producers.processed_by[clang]={processed_by['clang']}")
            if languages & {"C", "C++"}:
                evidence.append(
                    f"producers.language[{sorted(languages & {'C', 'C++'})[0]}]"
                )
            add("clang", evidence, "high")

        # Component WIT packages are literal versioned interface names.
        for pkg in (component_info or {}).get("wit_packages", []):
            version = str(pkg.get("version", ""))
            name = f"{pkg.get('namespace', '')}:{pkg.get('package', '')}"
            add(
                name if not version else f"{name}@{version}",
                [
                    f"component {'+'.join(pkg.get('direction', []))} of interface(s) "
                    + ", ".join(sorted(pkg.get("interfaces", [])))
                ],
                "high",
            )

        fastly_imports = [m for m in import_modules if m.startswith("fastly:")]
        if fastly_imports:
            add(
                "fastly-compute",
                [f"imports {sorted(set(fastly_imports))[0]}"],
                "high",
            )

        return hints

    def _wasi_signals_from_imports(
        self,
        imports: list[dict[str, Any]],
        component_info: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        wasi_modules = [
            str(imp.get("module", ""))
            for imp in imports
            if str(imp.get("module", "")).startswith("wasi")
        ]
        modules = sorted(set(wasi_modules))
        import_count = len(wasi_modules)

        variants: list[str] = []
        if "wasi_snapshot_preview1" in modules:
            variants.append("preview1")
        for module in modules:
            if not module.startswith("wasi:"):
                continue
            # Preview 2/3 declare versioned kebab-case interfaces such as
            # "wasi:cli/run@0.2.0"; the version decides the variant.
            if "@" in module:
                version = module.rsplit("@", 1)[1]
                if version.startswith("0.3"):
                    if "preview3" not in variants:
                        variants.append("preview3")
                    continue
            if "preview2" not in variants:
                variants.append("preview2")
        if any(module == "wasi_unstable" for module in modules):
            variants.append("legacy")
        if component_info:
            for variant in wasi_variants_from_interfaces(
                component_info.get("interfaces", [])
            ):
                if variant not in variants:
                    variants.append(variant)

        # Component interface imports already flow in as import records;
        # only interface names not seen there (e.g. export-only interfaces)
        # are added as extra modules.
        if component_info:
            extra = [
                iface
                for iface in component_info.get("interfaces", [])
                if iface.startswith("wasi:") and iface not in modules
            ]
            modules = sorted(set(modules) | set(extra))
            import_count += len(extra)

        confidence = "high" if modules else "none"
        return {
            "detected": bool(modules),
            "confidence": confidence,
            "import_modules": modules,
            "import_count": import_count,
            "variants": variants,
        }

    def _js_interface_signals(
        self,
        imports: list[dict[str, Any]],
        exports: list[dict[str, Any]],
        types: list[dict[str, Any]],
        functions: list[dict[str, Any]],
        start_function: int | None,
    ) -> dict[str, Any]:
        """Classify JavaScript-interface import/export signals from decoded descriptors."""
        signals: set[str] = set()
        js_imports: list[dict[str, str]] = []
        js_exports: list[dict[str, str]] = []
        # `wasm:*` namespaces are reserved for JS-API builtin-set wiring.
        builtin_sets = sorted(
            {
                str(imp.get("module", ""))[5:]
                for imp in imports
                if str(imp.get("module", "")).startswith("wasm:")
            }
        )

        for imp in imports:
            module = str(imp.get("module", ""))
            name = str(imp.get("name", ""))
            kind = str(imp.get("kind", ""))
            is_js_related = self._is_js_related_import(imp)

            if module in {"js", "wbg"}:
                signals.add("js_namespace_import")
            if module.startswith("wasm:"):
                signals.add("wasm_builtin_namespace_import")
            if module == "env" and any(
                token in name
                for token in (
                    "log",
                    "print",
                    "console",
                    "emscripten",
                    "invoke_",
                    "abort",
                )
            ):
                signals.add("env_glue_import")
            if name.startswith("__wbindgen") or name.startswith("__wbg_"):
                signals.add("wbindgen_pattern")
            if "emscripten" in name or name.startswith("invoke_"):
                signals.add("emscripten_pattern")

            if is_js_related:
                js_imports.append({"module": module, "name": name, "kind": kind})

        type_map = {
            int(t.get("index", -1)): t for t in types if isinstance(t.get("index"), int)
        }
        function_map = {
            int(fn.get("index", -1)): fn
            for fn in functions
            if isinstance(fn.get("index"), int)
        }
        import_type_map = {
            int(imp.get("index", -1)): imp.get("type_index")
            for imp in imports
            if str(imp.get("kind", "")) == "func" and isinstance(imp.get("index"), int)
        }

        signature_entries: list[dict[str, Any]] = []
        risky_import_signatures: list[dict[str, Any]] = []

        for imp in imports:
            if str(imp.get("kind", "")) != "func" or not self._is_js_related_import(
                imp
            ):
                continue
            sig = self._type_for_index(type_map, imp.get("type_index"))
            entry = {
                "source": "import",
                "module": str(imp.get("module", "")),
                "name": str(imp.get("name", "")),
                "type_index": imp.get("type_index"),
                "params": sig["params"],
                "results": sig["results"],
            }
            signature_entries.append(entry)
            reasons = self._signature_risk_reasons(sig["params"], sig["results"])
            if reasons:
                risky_import_signatures.append(
                    {
                        "module": entry["module"],
                        "name": entry["name"],
                        "type_index": entry["type_index"],
                        "params": entry["params"],
                        "results": entry["results"],
                        "reasons": reasons,
                    }
                )

        for exp in exports:
            name = str(exp.get("name", ""))
            kind = str(exp.get("kind", ""))
            is_js_related = False
            if name.startswith("__wbindgen") or name.startswith("__wbg_"):
                signals.add("wbindgen_pattern")
                is_js_related = True
            if "emscripten" in name:
                signals.add("emscripten_pattern")
                is_js_related = True
            if is_js_related:
                js_exports.append({"name": name, "kind": kind})

            if kind == "func":
                ref_index = exp.get("ref_index")
                type_index = import_type_map.get(ref_index)
                if type_index is None and isinstance(ref_index, int):
                    type_index = function_map.get(ref_index, {}).get("signature_index")
                sig = self._type_for_index(type_map, type_index)
                signature_entries.append(
                    {
                        "source": "export",
                        "name": name,
                        "index": ref_index,
                        "type_index": type_index,
                        "params": sig["params"],
                        "results": sig["results"],
                    }
                )

        has_externref = any(
            "externref" in (entry.get("params", []) + entry.get("results", []))
            for entry in signature_entries
        )
        has_i64 = any(
            "i64" in (entry.get("params", []) + entry.get("results", []))
            for entry in signature_entries
        )
        boundary_risks: set[str] = set()
        if has_externref and has_i64:
            boundary_risks.add("externref_i64_mix")
        if any(len(entry.get("results", [])) > 1 for entry in signature_entries):
            boundary_risks.add("multi_result_boundary")
        if any(
            self._has_ref_and_numeric_mix(
                entry.get("params", []),
                entry.get("results", []),
            )
            for entry in signature_entries
        ):
            boundary_risks.add("ref_numeric_mix")

        entry_trampolines = self._entry_trampoline_signals(
            exports=exports,
            start_function=start_function,
            functions=function_map,
        )

        js_string_builtins = sum(
            1 for imp in imports if str(imp.get("module", "")) == "wasm:js-string"
        )
        if js_string_builtins:
            signals.add("js_string_builtins")

        # Confidence is tied to explicit namespace signals before name heuristics.
        if {"js_namespace_import", "wasm_builtin_namespace_import"}.intersection(
            signals
        ):
            confidence = "high"
        elif signals:
            confidence = "medium"
        else:
            confidence = "none"

        return {
            "detected": bool(signals),
            "confidence": confidence,
            "signals": sorted(signals),
            "import_modules": sorted({item["module"] for item in js_imports}),
            "import_count": len(js_imports),
            "export_count": len(js_exports),
            "builtin_sets": builtin_sets,
            "js_string_builtins": js_string_builtins,
            "imports": js_imports,
            "exports": js_exports,
            "signature_surface": {
                "boundary_count": len(signature_entries),
                "risky_boundary_count": len(risky_import_signatures),
                "risks": sorted(boundary_risks),
                "entries": signature_entries,
            },
            "risky_import_signatures": risky_import_signatures,
            "entry_trampolines": entry_trampolines,
        }

    def _entry_trampoline_signals(
        self,
        exports: list[dict[str, Any]],
        start_function: int | None,
        functions: dict[int, dict[str, Any]],
    ) -> dict[str, Any]:
        candidate_names = {"run", "start", "main", "_start", "__wbindgen_start"}
        risky_ops = {
            "call_indirect",
            "return_call_indirect",
            "call_ref",
            "return_call_ref",
            "table.set",
            "table.grow",
            "table.fill",
            "table.copy",
            "table.init",
            "elem.drop",
        }
        trampolines: list[dict[str, Any]] = []
        seen: set[int] = set()

        candidate_indices = {
            int(exp.get("ref_index", -1))
            for exp in exports
            if str(exp.get("kind", "")) == "func"
            and str(exp.get("name", "")) in candidate_names
            and isinstance(exp.get("ref_index"), int)
        }
        if isinstance(start_function, int):
            candidate_indices.add(start_function)

        for index in sorted(i for i in candidate_indices if i >= 0):
            if index in seen or index not in functions:
                continue
            seen.add(index)
            fn = functions[index]
            instructions = fn.get("instructions", [])
            if len(instructions) > 10:
                continue
            fn_risky_ops = [
                str(ins.get("opcode", ""))
                for ins in instructions[:8]
                if str(ins.get("opcode", "")) in risky_ops
                or self._is_conversion_opcode(str(ins.get("opcode", "")))
            ]
            if fn_risky_ops:
                trampolines.append(
                    {
                        "index": index,
                        "name": str(fn.get("name", "")),
                        "instruction_count": len(instructions),
                        "risk_ops": fn_risky_ops,
                    }
                )

        return {
            "detected": bool(trampolines),
            "count": len(trampolines),
            "functions": trampolines,
        }

    def _is_js_related_import(self, imp: dict[str, Any]) -> bool:
        module = str(imp.get("module", ""))
        name = str(imp.get("name", ""))
        if module in {"js", "wbg"}:
            return True
        if module.startswith("wasm:"):
            return True
        if module == "env" and any(
            token in name
            for token in (
                "log",
                "print",
                "console",
                "emscripten",
                "invoke_",
                "abort",
            )
        ):
            return True
        if name.startswith("__wbindgen") or name.startswith("__wbg_"):
            return True
        return "emscripten" in name or name.startswith("invoke_")

    def _type_for_index(
        self, type_map: dict[int, dict[str, Any]], type_index: Any
    ) -> dict[str, list[str]]:
        if not isinstance(type_index, int) or type_index not in type_map:
            return {"params": [], "results": []}
        type_rec = type_map[type_index]
        return {
            "params": [str(v) for v in type_rec.get("params", [])],
            "results": [str(v) for v in type_rec.get("results", [])],
        }

    def _has_ref_and_numeric_mix(self, params: list[str], results: list[str]) -> bool:
        values = params + results
        has_ref = any(
            v in {"externref", "funcref", "anyref", "eqref", "i31ref"} for v in values
        )
        has_numeric = any(v in {"i32", "i64", "f32", "f64", "v128"} for v in values)
        return has_ref and has_numeric

    def _signature_risk_reasons(
        self, params: list[str], results: list[str]
    ) -> list[str]:
        reasons: list[str] = []
        values = params + results
        if "externref" in values and "i64" in values:
            reasons.append("externref_i64_mix")
        if len(results) > 1:
            reasons.append("multi_result_boundary")
        if self._has_ref_and_numeric_mix(params, results):
            reasons.append("ref_numeric_mix")
        return reasons

    def _is_conversion_opcode(self, opcode: str) -> bool:
        if opcode in {
            "i32.wrap_i64",
            "i64.extend_i32_s",
            "i64.extend_i32_u",
            "f32.demote_f64",
            "f64.promote_f32",
            "any.convert_extern",
            "extern.convert_any",
            "ref.cast",
            "ref.test",
            "br_on_cast",
            "br_on_cast_fail",
        }:
            return True
        return opcode.startswith(
            (
                "i32.trunc_",
                "i64.trunc_",
                "i32.extend",
                "f32.convert_",
                "f64.convert_",
                "i32.reinterpret_",
                "i64.reinterpret_",
                "f32.reinterpret_",
                "f64.reinterpret_",
            )
        )

    def _is_call_ref_guard_opcode(self, opcode: str) -> bool:
        return opcode in {
            "ref.is_null",
            "ref.test",
            "ref.cast",
            "br_on_null",
            "br_on_non_null",
            "br_on_cast",
            "br_on_cast_fail",
        }

    def _format_signals(
        self,
        module_version: int | None,
        sections: list[dict[str, Any]],
        errors: list[str],
        component_info: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        signals: list[str] = []
        custom_names = {
            str(sec.get("name", "")) for sec in sections if int(sec.get("id", -1)) == 0
        }

        if component_info is not None:
            signals.append("component_layer")
            if component_info.get("interfaces"):
                signals.append("component_interfaces")
            if component_info.get("errors"):
                signals.append("component_section_errors")
            return {
                "kind": "component",
                "confidence": "high",
                "signals": sorted(set(signals)),
                "module_version": module_version,
                "component_version": component_info.get("component_version"),
                "layer_version": component_info.get("layer_version"),
            }

        if module_version is None:
            signals.append("missing_module_version")
        elif module_version != 1:
            signals.append("non_core_version")

        # Common names seen in component-oriented binaries and toolchains.
        if {"component-type", "producers", "target_features"}.intersection(
            custom_names
        ):
            signals.append("component_or_toolchain_custom_section")

        # DWARF debug sections: unstripped builds leak build paths and symbol
        # names, which matters for triage and reverse engineering.
        if any(name.startswith(".debug_") for name in custom_names):
            signals.append("debug_info_present")

        # Branch hinting proposal: metadata.code.branch_hint custom section.
        if "metadata.code.branch_hint" in custom_names:
            signals.append("branch_hints_present")

        if errors:
            signals.append("parse_errors")

        if module_version != 1 and errors:
            kind = "invalid-core"
            confidence = "high"
        elif module_version != 1:
            kind = "possible-component"
            confidence = "medium"
        elif errors:
            kind = "invalid-core"
            confidence = "medium"
        else:
            kind = "core"
            confidence = "high"

        return {
            "kind": kind,
            "confidence": confidence,
            "signals": sorted(set(signals)),
            "module_version": module_version,
        }

    def _capabilities_from_imports(self, imports: list[dict[str, Any]]) -> set[str]:
        capabilities: set[str] = set()
        for imp in imports:
            module = str(imp.get("module", ""))
            name = str(imp.get("name", ""))
            kind = str(imp.get("kind", ""))

            if kind == "memory":
                capabilities.add("host.memory")
            elif kind == "table":
                capabilities.add("host.table")
            elif kind == "global":
                capabilities.add("host.global")
            elif kind == "tag":
                capabilities.add("host.tag")

            if module == "wasi_snapshot_preview1":
                if name.startswith("path_"):
                    capabilities.add("fs.path")
                if name.startswith("fd_"):
                    capabilities.add("fs.io")
                if name.startswith("sock_"):
                    capabilities.add("network")
                if name == "random_get":
                    capabilities.add("crypto.random")
                if name == "proc_exit":
                    capabilities.add("process.terminate")
                if name in {"clock_time_get", "poll_oneoff"}:
                    capabilities.add("clock.high_res")
            elif module == "wasi_unstable":
                if name.startswith("fd_"):
                    capabilities.add("fs.io")
                if name.startswith("path_"):
                    capabilities.add("fs.path")
                if name == "proc_exit":
                    capabilities.add("process.terminate")
            elif module.startswith("wasi:"):
                # Preview2-style namespaces expose capability intent in names.
                if any(token in name for token in ("filesystem", "path", "descriptor")):
                    capabilities.add("fs.path")
                if any(token in name for token in ("read", "write", "stream")):
                    capabilities.add("fs.io")
                if any(token in name for token in ("socket", "network")):
                    capabilities.add("network")
                if "random" in name:
                    capabilities.add("crypto.random")
                if "exit" in name or "terminate" in name:
                    capabilities.add("process.terminate")
                if "clock" in name:
                    capabilities.add("clock.high_res")

            if module in {"env", "wbg", "js"}:
                if any(token in name for token in ("log", "print")):
                    capabilities.add("host.logging")
                if "abort" in name or name == "proc_exit":
                    capabilities.add("process.terminate")
            if module in {"wbg", "js"}:
                capabilities.add("js.host")
            if module == "wasm:js-string":
                # JS String Builtins (phase 5): a reserved JS-API builtin set.
                # The host surface is still JavaScript, so it carries the same
                # weight as js.host.
                capabilities.add("js-strings")
                capabilities.add("js.host")
        return capabilities

    def _capabilities_from_opcodes(
        self,
        op_counts: dict[str, int],
        memories: list[dict[str, Any]],
        imports: list[dict[str, Any]] | None = None,
        types: list[dict[str, Any]] | None = None,
    ) -> set[str]:
        """Instruction-set capabilities from decoded opcodes and module types.

        Import-derived tokens describe what the module asks of its host; these
        describe which engine features the bytecode actually needs, which
        decides portability before deployment (for example Wasmi gates simd
        and memory64 behind crate features).
        """
        ops = set(op_counts)
        caps: set[str] = set()
        simd_lane_prefixes = (
            "v128.",
            "i8x16.",
            "i16x8.",
            "i32x4.",
            "i64x2.",
            "f32x4.",
            "f64x2.",
            "f16x8.",
        )
        if any(op.startswith(simd_lane_prefixes) for op in ops):
            caps.add("isa.simd")
        if any(".relaxed_" in op for op in ops):
            caps.add("isa.relaxed-simd")
        if any(
            op.startswith(("memory.atomic.", "i32.atomic.", "i64.atomic."))
            or op == "atomic.fence"
            for op in ops
        ):
            caps.add("isa.atomics")
        if any(
            op.startswith(
                ("struct.", "array.", "ref.test", "ref.cast", "ref.i31", "i31.get")
            )
            or op
            in {
                "any.convert_extern",
                "extern.convert_any",
                "br_on_cast",
                "br_on_cast_fail",
                "ref.eq",
            }
            for op in ops
        ) or any(
            # A struct/array type definition already requires GC support at
            # instantiation time, even in a module that never executes a GC
            # instruction (Kotlin/Wasm and dart2wasm emit type-heavy modules).
            str(t.get("kind", "func")) in {"struct", "array"}
            for t in (types or [])
        ):
            caps.add("isa.gc")
        if {
            "call_ref",
            "return_call_ref",
            "ref.as_non_null",
            "br_on_null",
            "br_on_non_null",
        } & ops:
            caps.add("isa.function-references")
        if {"return_call", "return_call_indirect", "return_call_ref"} & ops:
            caps.add("isa.tail-call")
        if any(
            isinstance(m.get("limits"), dict) and m["limits"].get("is_64")
            for m in memories
        ) or any(
            # Emscripten-style modules import their memory, so the memory
            # section alone misses the 64-bit index type.
            imp.get("kind") == "memory"
            and isinstance(imp.get("limits"), dict)
            and imp["limits"].get("is_64")
            for imp in (imports or [])
        ):
            caps.add("isa.memory64")
        if {"i64.add128", "i64.sub128", "i64.mul_wide_s", "i64.mul_wide_u"} & ops:
            caps.add("isa.wide-arithmetic")
        if {"try", "catch", "rethrow", "delegate", "catch_all"} & ops:
            caps.add("isa.legacy-exceptions")
        if {"try_table", "throw", "throw_ref"} & ops:
            caps.add("isa.exceptions")
        return caps

    def _build_findings(self, **kwargs: Any) -> list[dict[str, Any]]:
        capabilities: list[str] = kwargs["capabilities"]
        indirect_call_ops: int = kwargs["indirect_call_ops"]
        table_mutation_ops: int = kwargs["table_mutation_ops"]
        dynamic_funcs: set[int] = kwargs["dynamic_funcs"]
        table_mutation_funcs: set[int] = kwargs["table_mutation_funcs"]
        memory_grow_ops: int = kwargs["memory_grow_ops"]
        loop_memory_ops: int = kwargs["loop_memory_ops"]
        loop_memory_funcs: set[int] = kwargs["loop_memory_funcs"]
        loop_memory_grow_ops: int = kwargs["loop_memory_grow_ops"]
        loop_grow_funcs: set[int] = kwargs["loop_grow_funcs"]
        format_detection: dict[str, Any] = kwargs["format_detection"]
        loop_max_depth: int = kwargs["loop_max_depth"]
        js_interface_detection: dict[str, Any] = kwargs["js_interface_detection"]
        js_exposed_dynamic_funcs: set[int] = kwargs["js_exposed_dynamic_funcs"]
        js_exposed_table_mutation_funcs: set[int] = kwargs[
            "js_exposed_table_mutation_funcs"
        ]
        strings_detection: dict[str, Any] | None = kwargs.get("strings_detection")
        paths_from_export: list[list[int]] = kwargs.get("paths_from_export", [])
        relaxed_opcode_counts: dict[str, int] = kwargs.get("relaxed_opcode_counts", {})
        features_block: dict[str, Any] | None = kwargs.get("features_block")
        obfuscation_detection: dict[str, Any] | None = kwargs.get(
            "obfuscation_detection"
        )
        bytecode_vm_detection: dict[str, Any] | None = kwargs.get(
            "bytecode_vm_detection"
        )

        findings: list[dict[str, Any]] = []

        if {"fs.path", "network"}.issubset(set(capabilities)):
            findings.append(
                {
                    "id": "WASM-CAP-001",
                    "title": "Filesystem and network host capabilities are both imported",
                    "severity": "high",
                    "confidence": "high",
                    "evidence": {"capabilities": ["fs.path", "network"]},
                    "remediation": "Review sandbox policy and restrict host imports to least privilege.",
                }
            )

        if indirect_call_ops > 0 and table_mutation_ops > 0:
            findings.append(
                {
                    "id": "WASM-CFG-002",
                    "title": "Dynamic dispatch surface includes mutable table operations",
                    "severity": "high",
                    "confidence": "medium",
                    "evidence": {
                        "indirect_call_ops": indirect_call_ops,
                        "table_mutation_ops": table_mutation_ops,
                        "dynamic_funcs": sorted(i for i in dynamic_funcs if i >= 0),
                        "table_mutation_funcs": sorted(
                            i for i in table_mutation_funcs if i >= 0
                        ),
                    },
                    "remediation": "Prefer immutable dispatch tables or add strict index validation around table mutations.",
                }
            )

        # Growth alone is routine (allocator startup); the amplification pattern
        # is a memory.grow that executes inside a loop body, so that is what
        # fires the rule. Loop-context memory ops alone are not enough: nearly
        # every compiled program touches memory inside loops.
        if loop_memory_grow_ops > 0:
            grow_funcs = sorted(i for i in loop_grow_funcs if i >= 0)
            findings.append(
                {
                    "id": "WASM-DOS-003",
                    "title": "Memory growth occurs in loop context",
                    "severity": "high",
                    "confidence": "medium",
                    "evidence": {
                        "memory_grow_ops": memory_grow_ops,
                        "loop_memory_grow_ops": loop_memory_grow_ops,
                        "loop_memory_ops": loop_memory_ops,
                        "functions": grow_funcs[:50],
                        **({"functions_truncated": True} if len(grow_funcs) > 50 else {}),
                    },
                    "remediation": "Apply growth limits and add explicit loop bounds when executing untrusted inputs.",
                }
            )

        if loop_max_depth >= 3:
            findings.append(
                {
                    "id": "WASM-LOOP-004",
                    "title": "Deep loop nesting increases computational amplification risk",
                    "severity": "medium",
                    "confidence": "medium",
                    "evidence": {"max_loop_depth": loop_max_depth},
                    "remediation": "Add runtime fuel/step limits or watchdog timeouts for untrusted modules.",
                }
            )

        if format_detection.get("kind") in {"possible-component", "invalid-core"}:
            findings.append(
                {
                    "id": "WASM-FMT-005",
                    "title": "Module format may be non-core or parse-incompatible",
                    "severity": "medium",
                    "confidence": format_detection.get("confidence", "medium"),
                    "evidence": {
                        "kind": format_detection.get("kind"),
                        "signals": format_detection.get("signals", []),
                        "module_version": format_detection.get("module_version"),
                    },
                    "remediation": "Validate the artifact type and use a component-aware parser for component-model binaries.",
                }
            )

        if (
            js_interface_detection.get("detected")
            and indirect_call_ops > 0
            and table_mutation_ops > 0
            and js_exposed_dynamic_funcs
            and js_exposed_table_mutation_funcs
        ):
            evidence: dict[str, Any] = {
                "indirect_call_ops": indirect_call_ops,
                "table_mutation_ops": table_mutation_ops,
                "js_exposed_dynamic_funcs": sorted(
                    i for i in js_exposed_dynamic_funcs if i >= 0
                ),
                "js_exposed_table_mutation_funcs": sorted(
                    i for i in js_exposed_table_mutation_funcs if i >= 0
                ),
            }
            if paths_from_export:
                evidence["paths_from_export"] = paths_from_export
            findings.append(
                {
                    "id": "WASM-JSCFG-006",
                    "title": "JS-exposed entrypoints combine dynamic dispatch and mutable table operations",
                    "severity": "high",
                    "confidence": "medium",
                    "evidence": evidence,
                    "remediation": "Reduce mutable table writes in exported/JS-facing entrypoints and isolate dynamic dispatch behind strict validation.",
                }
            )

        if strings_detection is not None and strings_detection.get("detected"):
            # Only key/token/exfiltration-shaped signals justify high
            # severity; URLs and domains alone are routine in real binaries
            # (docs links, license text, crate metadata) and stay medium.
            high_severity_signals = {
                "aws_access_key",
                "jwt_token",
                "pem_private_key",
                "mining_indicator",
            }
            medium_severity_signals = {"url", "domain"}
            present = set(strings_detection.get("signals", []))
            hit_signals = sorted(
                (high_severity_signals | medium_severity_signals) & present
            )
            if hit_signals:
                findings.append(
                    {
                        "id": "WASM-STR-007",
                        "title": "Credential-like or IoC strings embedded in data segments",
                        "severity": "high"
                        if high_severity_signals & present
                        else "medium",
                        "confidence": "medium",
                        "evidence": {
                            "signals": hit_signals,
                            "counts": strings_detection.get("counts", {}),
                            "samples": strings_detection.get("samples", {}),
                        },
                        "remediation": "Review the embedded strings; confirm no secrets, C2/mining endpoints, or other indicators are baked into the binary.",
                    }
                )

        if relaxed_opcode_counts:
            # The closest a static tool gets to the Wasm deterministic profile:
            # relaxed SIMD is the principal source of cross-engine numeric
            # divergence, and engines like Wasm3 do not implement it at all.
            findings.append(
                {
                    "id": "WASM-ISA-008",
                    "title": "Relaxed SIMD instructions allow cross-engine numeric non-determinism",
                    "severity": "low",
                    "confidence": "high",
                    "evidence": {
                        "relaxed_opcode_count": sum(relaxed_opcode_counts.values()),
                        "opcodes": sorted(relaxed_opcode_counts)[:20],
                    },
                    "remediation": "If bit-identical results across engines are required, recompile with strict SIMD or verify every target engine implements the relaxed semantics you rely on.",
                }
            )

        miner_evidence = (
            evaluate_miner_heuristic(features_block or {}, strings_detection)
            if features_block is not None
            else None
        )
        if obfuscation_detection is not None:
            from .obfuscation import FINDING_SCORE_THRESHOLD, STRONG_SIGNALS

            signals_present = set(obfuscation_detection.get("signals", []))
            strong = signals_present & STRONG_SIGNALS
            score = obfuscation_detection.get("score", 0)
            if score >= FINDING_SCORE_THRESHOLD:
                severity = "high" if len(strong) >= 2 else "medium"
                findings.append(
                    {
                        "id": "WASM-OBF-010",
                        "title": "Obfuscation or packing signals present",
                        "severity": severity,
                        "confidence": "medium",
                        "evidence": {
                            "score": score,
                            "signals": sorted(signals_present),
                            "dispatcher_functions": obfuscation_detection.get(
                                "signal_details", {}
                            )
                            .get("dispatcher_loop", {})
                            .get("metric", {})
                            .get("dispatcher_functions", [])
                            if isinstance(
                                obfuscation_detection.get("signal_details", {})
                                .get("dispatcher_loop", {})
                                .get("metric", {}),
                                dict,
                            )
                            else [],
                            "packed_segments": obfuscation_detection.get(
                                "signal_details", {}
                            )
                            .get("packed_data", {})
                            .get("metric", []),
                            "duplicate_body_ratio": obfuscation_detection.get(
                                "signal_details", {}
                            )
                            .get("duplicate_body_ratio", {})
                            .get("metric", 0.0),
                            "median_function_instructions": obfuscation_detection.get(
                                "median_function_instructions"
                            ),
                            "exported_function_count": obfuscation_detection.get(
                                "exported_function_count"
                            ),
                        },
                        "remediation": "Review the flagged shapes against the module's expected origin; single weak signals are reported in detections.obfuscation without a finding.",
                    }
                )

        if bytecode_vm_detection is not None and bytecode_vm_detection["encoded_fetch"]:
            packed_segments = (
                ((obfuscation_detection or {}).get("signal_details") or {})
                .get("packed_data", {})
                .get("metric", [])
            )
            findings.append(
                {
                    "id": "WASM-VM-011",
                    "title": "Module interprets an encoded bytecode program",
                    # With a packed segment the module also ships data that
                    # can hold the program, so the logic is out of static reach.
                    "severity": "high" if packed_segments else "medium",
                    "confidence": bytecode_vm_detection["confidence"],
                    "evidence": {
                        "interpreters": [
                            item
                            for item in bytecode_vm_detection["interpreters"]
                            if item["fetch_encoding"] == "address-keyed"
                        ],
                        "interpreter_count": bytecode_vm_detection[
                            "interpreter_count"
                        ],
                        "packed_segments": packed_segments,
                    },
                    "remediation": "Treat the module's imports and strings as an incomplete description of its behaviour. Ask the publisher what the embedded program does, or observe the host calls it makes in an isolated environment.",
                }
            )

        if miner_evidence is not None:
            findings.append(
                {
                    "id": "WASM-MIN-009",
                    "title": "Compute-bound module matches the structural cryptojacking shape",
                    "severity": "medium",
                    "confidence": "medium"
                    if miner_evidence.get("mining_strings")
                    else "low",
                    "evidence": miner_evidence,
                    "remediation": "Triage the numeric kernels: confirm the module is an expected compute library, not a cryptominer. Numeric libraries can match this shape; string corroboration raises confidence.",
                }
            )

        return findings


def _fair_instruction_shares(lengths: list[int], budget: int) -> list[int]:
    """Max-min fair share of ``budget`` instructions across function lengths.

    Water-filling from the shortest function: every function still in play
    gets an equal slice of what remains, capped by its own length. Ties are
    broken by position so results are deterministic.
    """
    if budget <= 0:
        return [0] * len(lengths)
    order = sorted(range(len(lengths)), key=lambda i: (lengths[i], i))
    shares = [0] * len(lengths)
    remaining = budget
    for position, index in enumerate(order):
        still_playing = len(lengths) - position
        allowance = remaining // still_playing
        kept = min(lengths[index], allowance)
        shares[index] = kept
        remaining -= kept
    return shares


def _trim_function_instructions(
    fn: dict[str, Any], cap: int
) -> bool:
    """Trim one function's instruction list to ``cap`` entries, in place.

    ``instruction_count`` keeps the pre-trim value so consumers can still see
    the true body size; returns True when the function was actually trimmed.
    """
    instructions = fn.get("instructions")
    if not isinstance(instructions, list) or len(instructions) <= cap:
        return False
    fn["instructions_kept"] = cap
    fn["instructions_truncated"] = True
    fn["instructions"] = instructions[:cap]
    return True


def _segment_entropy(data: bytes) -> float:
    """Byte-level Shannon entropy of a data segment payload."""
    import math

    if not data:
        return 0.0
    counts: dict[int, int] = {}
    for byte in data:
        counts[byte] = counts.get(byte, 0) + 1
    size = len(data)
    entropy = 0.0
    for count in counts.values():
        probability = count / size
        if probability:
            entropy -= probability * math.log2(probability)
    return round(entropy, 4)


def _strip_instruction_streams(functions: list[dict[str, Any]]) -> None:
    """Drop emitted instruction streams, in place, after analysis ran.

    Consumers that only need metadata (SBOM generation, for example) set
    ``include_instructions=False``: analysis, the call graph, findings, and
    ``instruction_count`` still describe the full decode because the strip
    happens at emission time only. Each stripped function gains
    ``instructions_omitted: true`` so consumers can tell a stripped report
    from an empty function.
    """
    for fn in functions:
        if not isinstance(fn, dict):
            continue
        fn["instructions"] = []
        fn["instructions_omitted"] = True


def _budget_functions(
    functions: list[dict[str, Any]],
    budget: int | None,
    per_function: int | None,
    seen: set[int] | None = None,
) -> dict[str, Any] | None:
    """Apply an instruction budget to a list of function dicts, in place.

    The per-function cap applies first, then the max-min fair budget shares
    whatever is left across the capped lengths. ``seen`` tracks dict identity
    so aliased entries (the same dict reachable from two lists) are counted
    once. Returns the truncation block, or None when nothing was trimmed.
    """
    if seen is None:
        seen = set()
    unique = []
    for fn in functions:
        if not isinstance(fn, dict):
            continue
        marker = id(fn)
        if marker in seen:
            continue
        seen.add(marker)
        unique.append(fn)
    original_total = sum(len(fn.get("instructions") or []) for fn in unique)
    if per_function is not None:
        for fn in unique:
            _trim_function_instructions(fn, per_function)
    lengths = [len(fn.get("instructions") or []) for fn in unique]
    total_after_cap = sum(lengths)
    budget_hit = budget is not None and total_after_cap > budget
    if not budget_hit and original_total == total_after_cap:
        return None
    truncated_functions = 0
    if budget_hit:
        shares = _fair_instruction_shares(lengths, budget)
        for fn, share in zip(unique, shares):
            if _trim_function_instructions(fn, share):
                truncated_functions += 1
        kept = sum(shares)
    else:
        # Only the per-function cap bit; count the functions it trimmed.
        truncated_functions = sum(
            1 for fn in unique if fn.get("instructions_truncated")
        )
        kept = total_after_cap
    return {
        "instructions": {
            "budget": budget,
            "per_function_cap": per_function,
            "total_kept": kept,
            "total_original": original_total,
            "truncated_functions": truncated_functions,
            "function_count": len(unique),
        }
    }


def apply_instruction_budget(
    report: dict[str, Any],
    budget: int | None = None,
    per_function: int | None = None,
) -> dict[str, Any] | None:
    """Trim instruction streams in an already-built report, in place.

    Consumers holding a report built without budgets can apply the same
    trimming the parse-time parameters would have produced. Component trees
    are covered: top-level functions plus every nested core module's
    functions are trimmed, and aliased function dicts (the same object
    reachable from two lists) are counted once. Returns the truncation block
    describing what was kept, or None when nothing was trimmed.
    """
    if budget is None and per_function is None:
        return None
    seen: set[int] = set()
    blocks: list[dict[str, Any]] = []

    def visit(node: dict[str, Any]) -> None:
        block = _budget_functions(
            node.get("functions") or [], budget, per_function, seen
        )
        if block is not None:
            blocks.append(block)
        for module in (node.get("component") or {}).get("core_modules", []) or []:
            visit(module)
        for nested in (node.get("component") or {}).get("nested_components", []) or []:
            visit(nested)

    visit(report)
    if not blocks:
        return None
    instructions_blocks = [b["instructions"] for b in blocks]
    return {
        "instructions": {
            "budget": budget,
            "per_function_cap": per_function,
            "total_kept": sum(b["total_kept"] for b in instructions_blocks),
            "total_original": sum(b["total_original"] for b in instructions_blocks),
            "truncated_functions": sum(
                b["truncated_functions"] for b in instructions_blocks
            ),
            "function_count": sum(b["function_count"] for b in instructions_blocks),
            "blocks": instructions_blocks,
        }
    }


def _run_core_pipeline(
    data: bytes,
    filename: str = "<core-module>",
    strings_min_len: int = 5,
    include_strings: bool = True,
    include_call_graph: bool = True,
    max_instructions_per_function: int | None = None,
    instruction_budget: int | None = None,
    include_instructions: bool = True,
    include_demangled: bool = True,
    include_features: bool = True,
    include_cfg: bool = False,
) -> dict[str, Any]:
    """Run the two-pass core-module pipeline and return its full report."""
    options = ObjdumpOptions(mode=ObjdumpMode.RAW_DATA, filename=filename)
    state = ObjdumpState()

    # Pass 1: gather names, types, and all section metadata into shared state.
    BinaryReader(data, BinaryReaderObjdumpPrepass(data, options, state)).read_module()

    # Pass 2: collect function bodies and instruction streams.
    collector = _BinaryReaderJsonCollector(filename, state)
    BinaryReader(data, collector).read_module()
    return collector.build_report(
        strings_min_len=strings_min_len,
        include_strings=include_strings,
        include_call_graph=include_call_graph,
        max_instructions_per_function=max_instructions_per_function,
        instruction_budget=instruction_budget,
        include_instructions=include_instructions,
        include_demangled=include_demangled,
        include_features=include_features,
        include_cfg=include_cfg,
    )


def _aggregate_core_reports(
    core_reports: list[dict[str, Any]],
) -> dict[str, list[dict[str, Any]]]:
    """Merge per-core-module section lists into component-level lists.

    Merged entries carry the originating ``core_module`` index so consumers
    can attribute behavior back to the module that contains it.
    """
    keys = (
        "functions",
        "types",
        "imports",
        "exports",
        "globals",
        "tables",
        "memories",
        "data_segments",
        "elements",
        "tags",
    )
    merged: dict[str, list[dict[str, Any]]] = {key: [] for key in keys}
    for module_index, report in enumerate(core_reports):
        for key in keys:
            for entry in report.get(key, []):
                if isinstance(entry, dict):
                    entry = dict(entry)
                    entry["core_module"] = module_index
                merged[key].append(entry)
    return merged


def _build_component_report(
    data: bytes,
    filename: str,
    strings_min_len: int = 5,
    include_strings: bool = True,
    include_call_graph: bool = True,
    max_instructions_per_function: int | None = None,
    instruction_budget: int | None = None,
    include_instructions: bool = True,
    include_demangled: bool = True,
    include_features: bool = True,
    include_cfg: bool = False,
) -> dict[str, Any]:
    """Build a full triage report for a component-model binary.

    Nested core modules are decoded with the regular core pipeline and their
    section data is aggregated at the top level (each entry tagged with
    ``core_module``), so the analysis layer and downstream consumers see one
    combined behavior picture. Instruction budgets apply per core module:
    every nested module gets the full budget, and the per-module truncation
    blocks are aggregated under ``truncation.instructions.core_modules``.
    """
    component = parse_component_bytes(
        data,
        core_parse=lambda payload: _run_core_pipeline(
            payload,
            strings_min_len=strings_min_len,
            include_strings=include_strings,
            include_call_graph=include_call_graph,
            max_instructions_per_function=max_instructions_per_function,
            instruction_budget=instruction_budget,
            include_instructions=include_instructions,
            include_demangled=include_demangled,
            include_features=include_features,
            include_cfg=include_cfg,
        ),
    )
    sections = component.pop("sections", [])
    component_errors = list(component.pop("errors", []))

    merged = _aggregate_core_reports(component.get("core_modules", []))
    functions = merged["functions"]
    types = merged["types"]
    imports = merged["imports"]
    exports = merged["exports"]
    globals_ = merged["globals"]
    tables = merged["tables"]
    memories = merged["memories"]
    data_segments = merged["data_segments"]
    elements = merged["elements"]
    tags = merged["tags"]

    # Surface component interface imports as import records so the WASI and
    # capability detections see the component's host demands.
    for entry in component.get("imports", []):
        record = {
            "module": str(entry.get("name", "")),
            "name": "",
            "kind": "component-" + str(entry.get("kind", "unknown")),
            "core_module": None,
        }
        wit = parse_wit_name(str(entry.get("name", "")))
        if wit is not None:
            record["wit"] = wit
            record["suggested_purl"] = suggested_wit_purl(wit)
        attributes = entry.get("attributes") or []
        if attributes:
            record["attributes"] = attributes
        imports.append(record)
        # WASI 0.3.1 lets a plain-named import carry an `implements`
        # attribute naming the real interface; capability detection must see
        # the implemented interface, not just the plain name.
        for attr in attributes:
            implemented = str(attr.get("value", ""))
            if attr.get("kind") == "implements" and ":" in implemented:
                imports.append(
                    {
                        "module": implemented,
                        "name": "",
                        "kind": "component-implements",
                        "core_module": None,
                    }
                )

    errors = list(component_errors)
    for report in component.get("core_modules", []):
        errors.extend(report.get("errors", []))

    # Each core module report already contains its extracted strings; merge
    # them with a core_module tag so provenance survives aggregation. The
    # per-module extraction already honored strings_min_len/include_strings.
    strings: list[dict[str, Any]] = []
    strings_truncated = False
    if include_strings:
        for module_index, report in enumerate(component.get("core_modules", [])):
            for entry in report.get("strings", []):
                entry = dict(entry)
                entry["core_module"] = module_index
                strings.append(entry)
            strings_truncated = strings_truncated or bool(
                report.get("strings_truncated", False)
            )
    strings_detection = analyze_strings(
        # Secret/IoC screening is data-segment only, exactly as in the core
        # path: custom-section hits (.debug_str) carry a `source` label and
        # must not raise WASM-STR-007, whose wording promises linear-memory
        # provenance.
        [entry for entry in strings if entry.get("source") is None]
    )

    call_graph = None
    if include_call_graph:
        # Module-scoped merge: flattened function indices collide across core
        # modules, so nodes carry module_id and edges carry from_module /
        # to_module; canon lift/lower records contribute canon edges to
        # synthetic component:type<N> nodes. Each module keeps its own
        # reachability block.
        call_graph = merge_component_graphs(
            component.get("core_modules", []),
            component.get("canon_records", []),
        )

    module_version = data[4] | (data[5] << 8) | (data[6] << 16) | (data[7] << 24)
    component_info = dict(component)
    component_info["interfaces"] = component.get("interfaces", [])

    analysis = _BinaryReaderJsonCollector(filename, ObjdumpState())._build_analysis(
        functions=functions,
        types=types,
        imports=imports,
        exports=exports,
        data_segments=data_segments,
        sections=sections,
        module_version=module_version,
        start_function=None,
        errors=errors,
        strings_detection=strings_detection,
        call_graph=call_graph,
        component_info=component_info,
        memories=memories,
    )

    if not include_instructions:
        # Analysis has run; emission-time strip covers the aggregated
        # functions and every nested core module's own list.
        _strip_instruction_streams(functions)
        for module_report in component.get("core_modules", []):
            _strip_instruction_streams(module_report.get("functions", []))

    wit_packages = component.get("wit_packages", [])
    if wit_packages:
        analysis["wit_summary"] = {
            "package_count": len(wit_packages),
            "imported_packages": sum(
                1 for pkg in wit_packages if "import" in pkg["direction"]
            ),
            "exported_packages": sum(
                1 for pkg in wit_packages if "export" in pkg["direction"]
            ),
        }

    toolchain = _component_toolchain(component)

    report = {
        "file": filename,
        "module_version": module_version,
        "is_component": True,
        "report_contract": REPORT_CONTRACT,
        "section_count": len(sections),
        "sections": sections,
        "function_count": len(functions),
        "functions": functions,
        "types": types,
        "imports": imports,
        "exports": exports,
        "globals": globals_,
        "tables": tables,
        "memories": memories,
        "data_segments": data_segments,
        "elements": elements,
        "tags": tags,
        "strings": strings,
        "strings_truncated": strings_truncated,
        "call_graph": {
            k: v for k, v in call_graph.items() if not k.startswith("_")
        }
        if call_graph is not None
        else {},
        "toolchain": toolchain,
        "start_function": None,
        "component": component,
        "analysis": analysis,
        "errors": errors,
    }

    # Aggregate the per-core-module truncation blocks (each module received
    # the full budget independently) into the component-level block.
    module_blocks = []
    for module_index, module_report in enumerate(component.get("core_modules", [])):
        block = module_report.get("truncation")
        if block:
            entry = dict(block["instructions"])
            entry["core_module"] = module_index
            module_blocks.append(entry)
    if module_blocks:
        report["truncation"] = {
            "instructions": {
                "budget": instruction_budget,
                "per_function_cap": max_instructions_per_function,
                "total_kept": sum(b["total_kept"] for b in module_blocks),
                "total_original": sum(
                    b["total_original"] for b in module_blocks
                ),
                "truncated_functions": sum(
                    b["truncated_functions"] for b in module_blocks
                ),
                "function_count": sum(
                    b["function_count"] for b in module_blocks
                ),
                "core_modules": module_blocks,
            }
        }
    return report


def _component_toolchain(component: dict[str, Any]) -> dict[str, Any]:
    """Toolchain fingerprint from component producers, else first core module."""
    producers = component.get("producers") or {}
    if not producers:
        for report in component.get("core_modules", []):
            if report.get("toolchain", {}).get("languages") or report.get(
                "toolchain", {}
            ).get("processed_by"):
                return report["toolchain"]
    target_features = [
        {"enabled": enabled, "name": name}
        for enabled, name in component.get("target_features", [])
    ]
    return {
        "languages": [n for n, _ in producers.get("language", [])],
        "processed_by": [
            {"name": n, "version": v} for n, v in producers.get("processed-by", [])
        ],
        "sdks": [{"name": n, "version": v} for n, v in producers.get("sdk", [])],
        "target_features": target_features,
    }


def parse_wasm_bytes(
    data: bytes,
    filename: str = "<memory>",
    strings_min_len: int = 5,
    include_strings: bool = True,
    include_call_graph: bool = True,
    max_instructions_per_function: int | None = None,
    instruction_budget: int | None = None,
    include_instructions: bool = True,
    include_demangled: bool = True,
    include_features: bool = True,
    include_cfg: bool = False,
) -> dict[str, Any]:
    """Parse raw wasm bytes (core module or component) into a report.

    ``strings_min_len`` is the extraction threshold (must reach extraction to
    be effective below the default of 5); ``include_strings`` /
    ``include_call_graph`` opt out of the derived blocks for consumers that
    only need section data. ``max_instructions_per_function`` caps each
    function's emitted instruction stream; ``instruction_budget`` shares a
    total instruction budget across functions with max-min fair shares
    (per core module for components). Both default to None, which keeps the
    unbounded historical behavior; trimming never changes findings, the call
    graph, or ``instruction_count``. ``include_instructions=False`` omits
    emitted instruction streams entirely for metadata-only consumers; the
    analysis still describes the full decode.
    """
    if detect_component(data) is not None:
        return _build_component_report(
            data,
            filename,
            strings_min_len=strings_min_len,
            include_strings=include_strings,
            include_call_graph=include_call_graph,
            max_instructions_per_function=max_instructions_per_function,
            instruction_budget=instruction_budget,
            include_instructions=include_instructions,
            include_demangled=include_demangled,
            include_features=include_features,
            include_cfg=include_cfg,
        )
    return _run_core_pipeline(
        data,
        filename=filename,
        strings_min_len=strings_min_len,
        include_strings=include_strings,
        include_call_graph=include_call_graph,
        max_instructions_per_function=max_instructions_per_function,
        instruction_budget=instruction_budget,
        include_instructions=include_instructions,
        include_demangled=include_demangled,
        include_features=include_features,
        include_cfg=include_cfg,
    )


def parse_wasm_file(
    path: str,
    strings_min_len: int = 5,
    include_strings: bool = True,
    include_call_graph: bool = True,
    max_instructions_per_function: int | None = None,
    instruction_budget: int | None = None,
    include_instructions: bool = True,
    include_demangled: bool = True,
    include_features: bool = True,
    include_cfg: bool = False,
) -> dict[str, Any]:
    """Read and parse a wasm file path into a structured report dictionary."""
    try:
        with open(path, "rb") as wasm_file:
            return parse_wasm_bytes(
                wasm_file.read(),
                filename=path,
                strings_min_len=strings_min_len,
                include_strings=include_strings,
                include_call_graph=include_call_graph,
                max_instructions_per_function=max_instructions_per_function,
                instruction_budget=instruction_budget,
                include_instructions=include_instructions,
                include_demangled=include_demangled,
                include_features=include_features,
                include_cfg=include_cfg,
            )
    except OSError as exc:
        return {
            "file": path,
            "module_version": None,
            "is_component": False,
            "section_count": 0,
            "sections": [],
            "function_count": 0,
            "functions": [],
            "strings": [],
            "strings_truncated": False,
            "call_graph": {},
            "toolchain": _EMPTY_TOOLCHAIN,
            "analysis": _empty_analysis(),
            "errors": [f"Error reading {path}: {exc}"],
        }


_EMPTY_TOOLCHAIN: dict[str, Any] = {
    "languages": [],
    "processed_by": [],
    "sdks": [],
    "target_features": [],
}


def _empty_analysis() -> dict[str, Any]:
    """Analysis shape returned when a file cannot be read at all."""
    return {
        "summary": {
            "risk_score": 0,
            "risk_tier": "none",
            "finding_count": 0,
            "unknown_opcode_count": 0,
            "unknown_opcodes": [],
        },
        "detections": {
            "wasi": {
                "detected": False,
                "confidence": "none",
                "import_modules": [],
                "import_count": 0,
                "variants": [],
            },
            "js_interface": {
                "detected": False,
                "confidence": "none",
                "signals": [],
                "import_modules": [],
                "import_count": 0,
                "export_count": 0,
                "builtin_sets": [],
                "imports": [],
                "exports": [],
                "signature_surface": {
                    "boundary_count": 0,
                    "risky_boundary_count": 0,
                    "risks": [],
                    "entries": [],
                },
                "risky_import_signatures": [],
                "entry_trampolines": {
                    "detected": False,
                    "count": 0,
                    "functions": [],
                },
            },
            "format": {
                "kind": "invalid-core",
                "confidence": "high",
                "signals": ["file_read_error"],
                "module_version": None,
            },
            "strings": {
                "detected": False,
                "signals": [],
                "counts": {},
                "samples": {},
                "string_count": 0,
            },
        },
        "capabilities": [],
        "profiles": {},
        "findings": [],
    }


def parse_wasm_bytes_json(
    data: bytes,
    filename: str = "<memory>",
    indent: int = 2,
    strings_min_len: int = 5,
    include_strings: bool = True,
    include_call_graph: bool = True,
    max_instructions_per_function: int | None = None,
    instruction_budget: int | None = None,
    include_instructions: bool = True,
    include_demangled: bool = True,
    include_features: bool = True,
    include_cfg: bool = False,
) -> str:
    """Parse wasm bytes and serialize the structured report as JSON text."""
    report = parse_wasm_bytes(
        data,
        filename=filename,
        strings_min_len=strings_min_len,
        include_strings=include_strings,
        include_call_graph=include_call_graph,
        max_instructions_per_function=max_instructions_per_function,
        instruction_budget=instruction_budget,
        include_instructions=include_instructions,
        include_demangled=include_demangled,
        include_features=include_features,
        include_cfg=include_cfg,
    )
    return json.dumps(report, ensure_ascii=False, indent=indent)


def parse_wasm_file_json(
    path: str,
    indent: int = 2,
    strings_min_len: int = 5,
    include_strings: bool = True,
    include_call_graph: bool = True,
    max_instructions_per_function: int | None = None,
    instruction_budget: int | None = None,
    include_instructions: bool = True,
    include_demangled: bool = True,
    include_features: bool = True,
    include_cfg: bool = False,
) -> str:
    """Parse a wasm file and serialize the structured report as JSON text."""
    report = parse_wasm_file(
        path,
        strings_min_len=strings_min_len,
        include_strings=include_strings,
        include_call_graph=include_call_graph,
        max_instructions_per_function=max_instructions_per_function,
        instruction_budget=instruction_budget,
        include_instructions=include_instructions,
        include_demangled=include_demangled,
        include_features=include_features,
        include_cfg=include_cfg,
    )
    return json.dumps(report, ensure_ascii=False, indent=indent)

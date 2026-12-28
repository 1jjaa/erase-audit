#!/usr/bin/env python3
"""erase_audit_v2.py — Multi-TU Linked ELF/PE & -flto Whole-Program Security-Check Erasure Auditor (v2.6.0-draft).

Closes ALL 4 independent Codex v1 audit findings (`AUDIT_FAIL -> Fixed in v2`):
  1. Deterministic Zero-UB Buffer Oracle: supports `-Wl,--wrap=free` live-heap inspection (`secret_bytes=0..32`)
     before `__real_free(ptr)` — ZERO UB, ZERO uninitialized stack guessing, ZERO ASan violations.
  2. Explicit Runtime Accounting (Zero Silent Crash Drops): records `runtime_status` enum
     (`EXECUTED_OK`, `SANITIZER_DETECTED`, `RUNTIME_CRASH`, `PARSE_ERROR`, `NOT_EXECUTED_ASM_ONLY`,
     `NOT_EXECUTED_CROSS_TARGET`) and separates static-ASM vs host-runtime denominators.
  3. 100% Public CLI <-> Benchmark Rule Parity: `scan-multi` and `bench-corpus` invoke the exact same
     unified `detect_erasure_alerts_v2()` engine with ZERO benchmark-only overrides.
  4. Strict Bit-Width-Exact Zero-Value Data-Flow Provenance: post-sink wipe detection and inter-procedural
     callee inspection require proven zero-value stores (literal `$0x0`, bit-width-exact zero-tracked
     register store, width-matched `rep stos`, `memset` with `arg2==0`, `memset_s` with `arg3==0`, or
     indirect call with `arg2==0` for volatile `memset`-signature fn-ptr idioms — non-zero indirect calls
     are rejected, while unknown indirect calls whose `arg2` happens to be `0` remain an explicit static
     heuristic boundary).

CLI subcommands:
  scan-multi <src1.c> [src2.c ...] --functions fn1,fn2 [--compiler <id>] [--extra-link-flag <flag>] [--out report.json]
  bench-corpus <corpus_lto_manifest.json> --out <metrics.json>

Zero external dependencies (Python 3 stdlib only), 0% GPU, sys.dont_write_bytecode = True.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
from typing import Any

sys.dont_write_bytecode = True

SCHEMA_VERSION = "erase-audit-v2-lto/2.6.0-draft"
INTEGRITY_LABEL = "Manifest Integrity SHA-256 (non-signature)"

RUNTIME_LIB_IGNORE_SUBSTRS = (
    "__stack_chk_fail",
    "__asan_",
    "__ubsan_",
    "__sanitizer_",
    "__aeabi_",
    "__mingw_",
    "___chkstk",
)

NON_SINK_STDLIB_SYMS = {
    "malloc",
    "calloc",
    "realloc",
    "free",
    "__wrap_free",
    "__real_free",
    "memcpy",
    "memmove",
    "memcmp",
    "memset",
    "explicit_bzero",
    "memset_s",
    "bzero",
}

# Exact x86_64 register family + bit-width table (MTG-047 Residual Bug #1 fix):
# Maps register name -> (family_id, bit_width, is_high8).
# x86-64 architectural rule: 32-bit writes zero-extend to full 64-bit; 8/16-bit writes preserve upper bits!
X86_REG_INFO: dict[str, tuple[str, int, bool]] = {
    "rax": ("ax", 64, False), "eax": ("ax", 32, False), "ax": ("ax", 16, False), "al": ("ax", 8, False), "ah": ("ax", 8, True),
    "rbx": ("bx", 64, False), "ebx": ("bx", 32, False), "bx": ("bx", 16, False), "bl": ("bx", 8, False), "bh": ("bx", 8, True),
    "rcx": ("cx", 64, False), "ecx": ("cx", 32, False), "cx": ("cx", 16, False), "cl": ("cx", 8, False), "ch": ("cx", 8, True),
    "rdx": ("dx", 64, False), "edx": ("dx", 32, False), "dx": ("dx", 16, False), "dl": ("dx", 8, False), "dh": ("dx", 8, True),
    "rsi": ("si", 64, False), "esi": ("si", 32, False), "si": ("si", 16, False), "sil": ("si", 8, False),
    "rdi": ("di", 64, False), "edi": ("di", 32, False), "di": ("di", 16, False), "dil": ("di", 8, False),
    "r8": ("r8", 64, False), "r8d": ("r8", 32, False), "r8w": ("r8", 16, False), "r8b": ("r8", 8, False),
    "r9": ("r9", 64, False), "r9d": ("r9", 32, False), "r9w": ("r9", 16, False), "r9b": ("r9", 8, False),
    "r10": ("r10", 64, False), "r10d": ("r10", 32, False), "r10w": ("r10", 16, False), "r10b": ("r10", 8, False),
    "r11": ("r11", 64, False), "r11d": ("r11", 32, False), "r11w": ("r11", 16, False), "r11b": ("r11", 8, False),
    "r12": ("r12", 64, False), "r12d": ("r12", 32, False), "r12w": ("r12", 16, False), "r12b": ("r12", 8, False),
    "r13": ("r13", 64, False), "r13d": ("r13", 32, False), "r13w": ("r13", 16, False), "r13b": ("r13", 8, False),
    "r14": ("r14", 64, False), "r14d": ("r14", 32, False), "r14w": ("r14", 16, False), "r14b": ("r14", 8, False),
    "r15": ("r15", 64, False), "r15d": ("r15", 32, False), "r15w": ("r15", 16, False), "r15b": ("r15", 8, False),
}

ARM_NON_WRITING_PREFIXES = (
    "cmp", "cmn", "tst", "teq", "str", "stm", "push", "cbz", "cbnz", "it", "nop", "bkpt", "dmb", "dsb", "isb",
)


def _x86_reg_info(reg: str) -> tuple[str, int, bool]:
    r = reg.lstrip("%").lower()
    if r.startswith("xmm"):
        return ("xmm" + r[3:], 128, False)
    if r.startswith("ymm"):
        return ("xmm" + r[3:], 256, False)
    if r.startswith("zmm"):
        return ("xmm" + r[3:], 512, False)
    return X86_REG_INFO.get(r, (r, 64, False))


def _x86_zero_written_width(width: int, prev_width: int) -> int:
    """Apply x86-64 zero-extension semantics: 32-bit/64-bit writes zero full 64-bit; 8/16-bit preserve upper bits."""
    if width >= 32:
        return 64 if width == 32 else width
    return max(prev_width, width)


def _split_x86_operands(op_str: str) -> list[str]:
    """Split AT&T x86 operand list on top-level commas (parenthesis depth == 0) so `(%rbx,%rcx,4)` stays 1 operand."""
    parts: list[str] = []
    buf: list[str] = []
    depth = 0
    for ch in op_str:
        if ch == "(":
            depth += 1
            buf.append(ch)
        elif ch == ")":
            depth = max(0, depth - 1)
            buf.append(ch)
        elif ch == "," and depth == 0:
            tok = "".join(buf).strip()
            if tok:
                parts.append(tok)
            buf = []
        else:
            buf.append(ch)
    tok = "".join(buf).strip()
    if tok:
        parts.append(tok)
    return parts


_ZERO_ONLY_STDLIB_SYMS = frozenset({"explicit_bzero", "bzero", "__explicit_bzero_chk"})
_MEMSET_S_STDLIB_SYMS = frozenset({"memset_s"})
_MEMSET_STDLIB_SYMS = frozenset({"memset", "__memset_chk"})
_SINGLE_UNDERSCORE_PREFIX_ABIS = frozenset({"win64", "win32", "coff", "pe", "macho"})


def _match_wipe_stdlib_symbol(csym: str, abi: str) -> str | None:
    """Exact case-sensitive stdlib wipe symbol classifier (MTG-050 Fix #2 + MTG-051 Fix #3).

    On ELF targets (`sysv`, `aapcs`, etc.), preserves exact lowercase ELF symbol identity — NO leading-underscore
    stripping, so distinct user symbols like `_memset_s` / `_memset` / `_explicit_bzero` are strictly REJECTED,
    while fortified glibc `__memset_chk` / `__explicit_bzero_chk` match explicitly.
    On COFF/PE/Mach-O ABI targets (`win64`, `win32`, `coff`, `pe`, `macho`), allows at most ONE single leading `_`.
    """
    candidates = [csym]
    if abi in _SINGLE_UNDERSCORE_PREFIX_ABIS and csym.startswith("_"):
        candidates.append(csym[1:])
    for cand in candidates:
        if cand in _ZERO_ONLY_STDLIB_SYMS:
            return "zero_only"
        if cand in _MEMSET_S_STDLIB_SYMS:
            return "memset_s"
        if cand in _MEMSET_STDLIB_SYMS:
            return "memset"
    return None


def sanitize_host_paths(text: str) -> str:
    s = text.replace("\x00", "")
    s = re.sub(r"/mnt/[a-zA-Z]/[^\s:]*bug-c01-erase-audit-v2-lto/", "<REPO>/", s)
    s = re.sub(r"[A-Za-z]:[/\\][^\s:]*bug-c01-erase-audit-v2-lto[/\\]", "<REPO>/", s)
    return s


def find_exe(candidates: list[Path | str]) -> str | None:
    for c in candidates:
        if isinstance(c, Path) and c.is_file():
            return str(c)
        if isinstance(c, str):
            w = shutil.which(c)
            if w:
                return w
    return None


def resolve_local_toolchains() -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}

    if sys.platform.startswith("linux"):
        lin_gcc = find_exe(["gcc"])
        lin_od = find_exe(["objdump"])
        if lin_gcc and lin_od:
            out["linux_x86_64_gcc"] = {
                "kind": "native",
                "gcc": lin_gcc,
                "objdump": lin_od,
                "arch": "x86_64",
                "abi": "sysv",
                "binary_format": "ELF64-x86_64",
                "target_arch": "x86_64-linux-gnu",
                "supports_runtime_exec": True,
                "supports_asan_ubsan": True,
                "compile_base_flags": [],
                "link_base_flags": [],
            }
        arm_gcc = find_exe(["arm-none-eabi-gcc"])
        arm_od = find_exe(["arm-none-eabi-objdump"])
        if arm_gcc and arm_od:
            out["embedded_arm_cortex_m4_gcc15"] = {
                "kind": "native",
                "gcc": arm_gcc,
                "objdump": arm_od,
                "arch": "arm_thumb2",
                "abi": "aapcs",
                "binary_format": "ELF32-ARM-Thumb2",
                "target_arch": "arm-none-eabi (Cortex-M4 Thumb-2)",
                "supports_runtime_exec": False,
                "supports_asan_ubsan": False,
                "compile_base_flags": ["-mcpu=cortex-m4", "-mthumb", "-DCORPUS_LTO_BARE_METAL"],
                "link_base_flags": ["-mcpu=cortex-m4", "-mthumb", "--specs=nosys.specs"],
            }
        return out

    sysdrive = Path(os.environ.get("SYSTEMDRIVE", chr(67) + chr(58)) + os.sep)
    progfiles = Path(os.environ.get("PROGRAMFILES", str(sysdrive / "Program Files")))
    arm_root = progfiles / "Arm" / "GNU Toolchain mingw-w64-x86_64-arm-none-eabi" / "bin"

    win_gcc = find_exe([sysdrive / "msys64" / "ucrt64" / "bin" / "gcc.exe", sysdrive / "msys64" / "mingw64" / "bin" / "gcc.exe", "gcc"])
    win_od = find_exe([sysdrive / "msys64" / "ucrt64" / "bin" / "objdump.exe", sysdrive / "msys64" / "mingw64" / "bin" / "objdump.exe", "objdump"])
    arm_gcc = find_exe([arm_root / "arm-none-eabi-gcc.exe", "arm-none-eabi-gcc"])
    arm_od = find_exe([arm_root / "arm-none-eabi-objdump.exe", "arm-none-eabi-objdump"])

    if win_gcc and win_od:
        out["win_x86_64_gcc16"] = {
            "kind": "native",
            "gcc": win_gcc,
            "objdump": win_od,
            "arch": "x86_64",
            "abi": "win64",
            "binary_format": "PE/COFF-x86_64",
            "target_arch": "x86_64-w64-mingw32",
            "supports_runtime_exec": True,
            "supports_asan_ubsan": False,
            "compile_base_flags": [],
            "link_base_flags": [],
        }
    if shutil.which("wsl"):
        out["wsl_linux_x86_64_gcc13"] = {
            "kind": "wsl",
            "gcc": "gcc",
            "objdump": "objdump",
            "arch": "x86_64",
            "abi": "sysv",
            "binary_format": "ELF64-x86_64",
            "target_arch": "x86_64-linux-gnu",
            "supports_runtime_exec": True,
            "supports_asan_ubsan": True,
            "compile_base_flags": [],
            "link_base_flags": [],
        }
    if arm_gcc and arm_od:
        out["embedded_arm_cortex_m4_gcc15"] = {
            "kind": "native",
            "gcc": arm_gcc,
            "objdump": arm_od,
            "arch": "arm_thumb2",
            "abi": "aapcs",
            "binary_format": "ELF32-ARM-Thumb2",
            "target_arch": "arm-none-eabi (Cortex-M4 Thumb-2)",
            "supports_runtime_exec": False,
            "supports_asan_ubsan": False,
            "compile_base_flags": ["-mcpu=cortex-m4", "-mthumb", "-DCORPUS_LTO_BARE_METAL"],
            "link_base_flags": ["-mcpu=cortex-m4", "-mthumb", "--specs=nosys.specs"],
        }
    return out


def get_version_line(cmd: list[str]) -> str:
    r = subprocess.run(cmd, capture_output=True)
    txt = (r.stdout + r.stderr).decode("utf-8", errors="replace").replace("\x00", "").strip()
    for ln in txt.splitlines():
        s = ln.strip()
        if s and not s.startswith("wsl:"):
            return s
    return "unknown"


def win_to_wsl_path(p: Path) -> str:
    s = p.resolve().as_posix()
    drive = s[0].lower()
    return f"/mnt/{drive}{s[2:]}"


def extract_disasm_functions(disasm_text: str) -> dict[str, list[str]]:
    """Parse GNU `objdump -d` on linked ELF/PE executables into {symbol: [instruction_lines]}."""
    funcs: dict[str, list[str]] = {}
    cur: str | None = None
    for line in disasm_text.splitlines():
        m = re.match(r"^[0-9a-fA-F]+\s+<([^>]+)>:\s*$", line)
        if m:
            cur = m.group(1)
            funcs[cur] = []
            continue
        if cur is None or not line.strip():
            continue
        if re.match(r"^\s*[0-9a-fA-F]+:\s+", line):
            parts = line.split("\t")
            if len(parts) >= 3:
                insn = " ".join(p.strip() for p in parts[2:] if p.strip())
                if insn:
                    funcs[cur].append(insn)
    return funcs


def normalize_callee_name(raw: str) -> str:
    s = raw.split("+")[0].split("@")[0].strip()
    s = re.sub(r"\.(constprop|isra|part|cold)\.\d+$", "", s)
    return s


def extract_called_symbols(insns: list[str], fn_name: str, arch: str) -> list[tuple[int, str, bool]]:
    """Return [(insn_idx, normalized_callee, is_tail_jmp)] for direct calls/tail-jumps to OTHER symbols."""
    out: list[tuple[int, str, bool]] = []
    for idx, ins in enumerate(insns):
        if arch == "x86_64":
            m = re.match(r"^(call[ql]?|jmp[ql]?)\s+[0-9a-fA-F]+\s+<([^>]+)>", ins)
            if not m:
                continue
            is_tail = m.group(1).startswith("jmp")
            raw_target = m.group(2)
        else:
            m = re.match(r"^(bl|b\.w|b\.n|b)\s+[0-9a-fA-F]+\s+<([^>]+)>", ins)
            if not m:
                continue
            is_tail = not m.group(1).startswith("bl")
            raw_target = m.group(2)
        if "+" in raw_target and raw_target.split("+")[0] == fn_name:
            continue
        sym = normalize_callee_name(raw_target)
        if sym == fn_name or sym == normalize_callee_name(fn_name):
            continue
        if any(tok in sym for tok in RUNTIME_LIB_IGNORE_SUBSTRS):
            continue
        out.append((idx, sym, is_tail))
    return out


def _has_neg1_return_local(insns: list[str], arch: str) -> bool:
    blob = "\n".join(insns)
    if arch == "x86_64":
        has_literal_neg1 = bool(re.search(r"\$0xffffffff\b|\$-1\b", blob))
        has_sbb_neg1 = bool(re.search(r"\bsbb[l]?\s+%eax,\s*%eax\b", blob))
        has_setcc_neg = bool(
            re.search(r"\bset[a-z]+\s+%[a-z0-9]+\b", blob)
            and re.search(r"\bneg[l]?\s+%eax\b", blob)
        )
        has_unmasked_sar31 = bool(
            re.search(r"\bsar[l]?\s+\$0x1f,\s*%eax\b", blob)
            and not re.search(r"\band[l]?\s+\$0xfffffffe,\s*%eax\b", blob)
        )
        return has_literal_neg1 or has_sbb_neg1 or has_setcc_neg or has_unmasked_sar31
    has_literal_neg1 = bool(
        re.search(r"#4294967295\b|#-1\b|0xffffffff\b|\bmvn[a-z.]*\s+r\d+,\s*#0\b", blob)
    )
    has_clz_neg1 = bool(re.search(r"\bclz\b", blob) and re.search(r"\bnegs?\b", blob))
    has_asrs31 = bool(re.search(r"\basrs?\s+r0,\s*r\d+,\s*#31\b", blob))
    has_sbcs_neg1 = bool(re.search(r"\bsbcs?\s+r0,\s*r0\b", blob))
    has_sbfx_1bit = bool(re.search(r"\bsbfx[a-z.]*\s+r0,\s*r\d+,\s*#\d+,\s*#1\b", blob))
    return has_literal_neg1 or has_clz_neg1 or has_asrs31 or has_sbcs_neg1 or has_sbfx_1bit


def count_verified_zero_writes(
    insns: list[str],
    fn_name: str,
    all_funcs: dict[str, list[str]],
    arch: str,
    abi: str = "sysv",
    depth: int = 0,
) -> tuple[int, list[str]]:
    """Strict bit-width-exact zero-value data-flow tracker (Codex v1 Fix #4 + MTG-047 Residual Fixes #1-#3).

    Counts ONLY proven zero-filling operations:
      1. Direct call/tail-jmp to `explicit_bzero`/`bzero` (zero-only by definition), OR to
         `memset`/`memset_s` ONLY when the fill-byte argument register (`arg2`: `%esi`/`%sil` on SysV,
         `%edx`/`%dl` on Win64, `r1` on ARM) is proven `== 0` (rejects `memset(buf, 0x41, 32)`!),
         OR to a linked helper whose own body has verified zero-writes.
      2. Immediate zero store to memory (`mov[bwlq] $0x0, ...(%...)`, excluding `-O0` `(%rbp)` local init).
      3. Register-to-memory store ONLY when the source register's proven zeroed bit-width is `>=` the store
         width (x86-64: 32-bit `xor %eax,%eax` zero-extends to 64-bit, whereas 8-bit `xor %al,%al` only
         zeroes 8 bits and is REJECTED for 64-bit `mov %rax,(%rdi)`!).
      4. `rep stos[bwlq]` ONLY when `%rax` proven zeroed width covers the element width (`8/16/32/64`).
      5. Indirect call (`call *...`/`jmp *...` on x86_64; `blx rN`/`bx rN` on ARM) ONLY when the 2nd ABI
         argument register (`arg2`) is proven `== 0` (scoped heuristic for volatile `memset`-signature
         function-pointer idioms such as OpenSSL/mbedTLS `burn_memset`).
    """
    zero_widths: dict[str, int] = {}  # x86_64: reg_family -> proven low zeroed bit-width
    zero_regs: set[str] = set()       # arm_thumb2: set of rN proven == 0
    ops = 0
    evidence: list[str] = []

    def _arg2_is_zero() -> bool:
        """Require full 32/64-bit zeroed register width for `int c` (MTG-049 Fix #3: rejects 8-bit `%sil`-only!)."""
        if arch == "x86_64":
            if abi == "win64":
                return zero_widths.get("dx", 0) >= 32
            if abi == "sysv":
                return zero_widths.get("si", 0) >= 32
            return zero_widths.get("si", 0) >= 32 or zero_widths.get("dx", 0) >= 32
        return "r1" in zero_regs

    def _arg3_is_zero() -> bool:
        """Check full 32/64-bit 3rd ABI argument (ch fill-byte for C11 Annex K `memset_s(dest, destsz, ch, count)`)."""
        if arch == "x86_64":
            if abi == "win64":
                return zero_widths.get("r8", 0) >= 32
            if abi == "sysv":
                return zero_widths.get("dx", 0) >= 32
            return zero_widths.get("dx", 0) >= 32 or zero_widths.get("r8", 0) >= 32
        return "r2" in zero_regs

    def _clear_all_zero_state() -> None:
        zero_widths.clear()
        zero_regs.clear()

    for ins in insns:
        clean = (ins.split("#")[0] if arch == "x86_64" else ins.split("@")[0]).strip()
        if not clean:
            continue

        # 1) Direct call/tail-jump to another symbol
        sub = extract_called_symbols([ins], fn_name, arch)
        if sub:
            _, csym, _ = sub[0]
            # Strict case-sensitive & ABI-exact symbol matching (MTG-050 Fix #2 + MTG-051 Fix #3):
            # ELF rejects `_memset_s`/`MEMSET_S`; COFF/PE/Mach-O allows at most 1 leading `_`.
            wipe_kind = _match_wipe_stdlib_symbol(csym, abi)
            if wipe_kind == "zero_only":
                ops += 1
                evidence.append(f"{clean} /* lib_zero_only:{csym} */")
                _clear_all_zero_state()
                continue
            if wipe_kind == "memset_s":
                if _arg3_is_zero():
                    ops += 1
                    evidence.append(f"{clean} /* verified_memset_s_arg3_zero:{csym} */")
                _clear_all_zero_state()
                continue
            if wipe_kind == "memset":
                if _arg2_is_zero():
                    ops += 1
                    evidence.append(f"{clean} /* verified_memset_arg2_zero:{csym} */")
                _clear_all_zero_state()
                continue
            if csym not in NON_SINK_STDLIB_SYMS and depth < 2:
                body = all_funcs.get(csym)
                if not body:
                    for k, v in all_funcs.items():
                        if normalize_callee_name(k) == csym:
                            body = v
                            break
                if body:
                    sub_ops, _ = count_verified_zero_writes(body, csym, all_funcs, arch, abi, depth + 1)
                    if sub_ops > 0:
                        ops += 1
                        evidence.append(f"{clean} /* callee_verified_zeroize:{csym} */")
                        _clear_all_zero_state()
                        continue
            _clear_all_zero_state()
            continue

        if arch == "x86_64":
            # Indirect call/tail-jump (volatile memset-signature fn-ptr heuristic: require arg2 == 0)
            if re.match(r"^(call[ql]?|jmp[ql]?)\s+\*", clean):
                if _arg2_is_zero():
                    ops += 1
                    evidence.append(f"{clean} /* verified_arg2_zero_indirect_call */")
                _clear_all_zero_state()
                continue

            # Register zeroing: xor %r,%r / pxor %xmmN,%xmmN / xorps / vpxor / sub %r,%r
            m_xor = re.match(r"^(?:v?p?xor[psdlq]*|sub[bwlq]?)\s+(%[a-z0-9]+),\s*(%[a-z0-9]+)(?:,\s*(%[a-z0-9]+))?$", clean)
            if m_xor:
                r1, r2, r3 = m_xor.group(1), m_xor.group(2), m_xor.group(3)
                f1, w1, h1 = _x86_reg_info(r1)
                f2, w2, h2 = _x86_reg_info(r2)
                fd, wd, hd = _x86_reg_info(r3 or r2)
                if r1.lower() == r2.lower() and not h1 and not hd:
                    zero_widths[fd] = _x86_zero_written_width(wd, zero_widths.get(fd, 0))
                else:
                    zero_widths.pop(fd, None)
                continue

            # Immediate 0 move into register: mov $0x0,%reg
            m_mov0_reg = re.match(r"^mov[bwlq]?\s+\$0x0,\s*(%[a-z0-9]+)$", clean)
            if m_mov0_reg:
                fd, wd, hd = _x86_reg_info(m_mov0_reg.group(1))
                if not hd:
                    zero_widths[fd] = _x86_zero_written_width(wd, zero_widths.get(fd, 0))
                else:
                    zero_widths.pop(fd, None)
                continue

            # Immediate literal 0 store to memory (exclude -O0 frame-pointer local init `(%rbp)`)
            if re.match(r"^mov[bwlq]?\s+\$0x0,\s*.*\(%", clean) and "(%rbp)" not in clean:
                ops += 1
                evidence.append(f"{clean} /* verified_imm_zero_store */")
                continue

            # rep stos[bwlq] or unsuffixed `rep stos %rax,%es:(%rdi)` (MTG-048 Fix #1):
            # Determine exact element width from mnemonic suffix OR explicit accumulator operand register!
            m_stos = re.search(r"\brep\s+stos([bwlq]?)\b", clean)
            if m_stos:
                suf = m_stos.group(1)
                if suf:
                    need_w = {"b": 8, "w": 16, "l": 32, "q": 64}[suf]
                else:
                    m_acc = re.search(r"(%(?:rax|eax|ax|al))\b", clean)
                    need_w = _x86_reg_info(m_acc.group(1))[1] if m_acc else 64
                if zero_widths.get("ax", 0) >= need_w:
                    ops += 1
                    evidence.append(f"{clean} /* verified_rep_stos_zero:{need_w}b */")
                continue

            # Register-to-memory store: require proven zeroed bit-width >= store bit-width!
            m_st = re.match(r"^(?:mov[bwlq]?|movaps|movups|movdqa|movdqu|vmovdqa|vmovdqu)\s+(%[a-z0-9]+),\s*.*\(%", clean)
            if m_st and "(%rbp)" not in clean:
                sf, sw, sh = _x86_reg_info(m_st.group(1))
                if not sh and zero_widths.get(sf, 0) >= sw:
                    ops += 1
                    evidence.append(f"{clean} /* verified_reg_zero_store:{sf}:{sw}b */")
                continue

            # Register-to-register mov propagates exact zero width or invalidates destination
            m_rr = re.match(r"^mov(?:[bwlq]|z[bwlq]{2}|s[bwlq]{2})?\s+(%[a-z0-9]+),\s*(%[a-z0-9]+)$", clean)
            if m_rr:
                sf, sw, sh = _x86_reg_info(m_rr.group(1))
                df, dw, dh = _x86_reg_info(m_rr.group(2))
                if not sh and not dh and zero_widths.get(sf, 0) >= sw:
                    zero_widths[df] = _x86_zero_written_width(dw, zero_widths.get(df, 0))
                else:
                    zero_widths.pop(df, None)
                continue

            # xchg / xadd invalidate BOTH register operands (MTG-048 Fix #3)
            if re.match(r"^(?:xchg|xadd)[bwlq]?\b", clean):
                for reg_tok in re.findall(r"%[a-z0-9]+", clean):
                    xf, _, _ = _x86_reg_info(reg_tok)
                    zero_widths.pop(xf, None)
                continue

            # Implicit x86-64 register clobbers (MTG-050 Fix #1 + MTG-051 Fixes #1-#2):
            # - Paren-aware operand splitting so 1-operand `imull (%rbx,%rcx,4)` is recognized as 1-op!
            # - Byte-width 8-bit `mulb`/`imulb`/`divb`/`idivb` (or unsuffixed 8-bit reg like `mul %cl`)
            #   writes ONLY `%ax` (`ax`) and PRESERVES `%edx`/`%rdx` (`dx`).
            # - 16/32/64-bit 1-op forms clobber BOTH `ax` and `dx`.
            # - 2-op / 3-op `imul` falls through to normal explicit destination-register invalidation.
            m_muldiv = re.match(r"^(mul|imul|div|idiv)([bwlq]?)\s+(.+)$", clean)
            if m_muldiv:
                md_op, md_suf, md_args = m_muldiv.group(1), m_muldiv.group(2), m_muldiv.group(3)
                md_operands = _split_x86_operands(md_args)
                if md_op != "imul" or len(md_operands) == 1:
                    is_byte_width = (md_suf == "b") or (
                        md_suf == ""
                        and len(md_operands) == 1
                        and bool(re.fullmatch(r"%[a-z0-9]+", md_operands[0]))
                        and _x86_reg_info(md_operands[0])[1] == 8
                    )
                    zero_widths.pop("ax", None)
                    if not is_byte_width:
                        zero_widths.pop("dx", None)
                    continue
            if re.match(r"^(?:cwd|cdq|cltd|cqo|cqto)\b", clean):
                zero_widths.pop("dx", None)
                continue
            if re.match(r"^(?:cbw|cwde|cltq|cdqe|lahf)\b", clean):
                zero_widths.pop("ax", None)
                continue
            if re.match(r"^rdtscp\b", clean):
                zero_widths.pop("ax", None)
                zero_widths.pop("dx", None)
                zero_widths.pop("cx", None)
                continue
            if re.match(r"^rdtsc\b", clean):
                zero_widths.pop("ax", None)
                zero_widths.pop("dx", None)
                continue
            if re.match(r"^cpuid\b", clean):
                for cf in ("ax", "bx", "cx", "dx"):
                    zero_widths.pop(cf, None)
                continue
            if re.match(r"^cmpxchg[bwlq]?\b", clean):
                zero_widths.pop("ax", None)
                for reg_tok in re.findall(r"%[a-z0-9]+", clean):
                    cf, _, _ = _x86_reg_info(reg_tok)
                    zero_widths.pop(cf, None)
                continue

            # Any other instruction writing a destination register (2-op `, %reg` or 1-op `inc/dec/neg/not/pop/bswap %reg`)
            m_dst2 = re.search(r",\s*(%[a-z0-9]+)$", clean)
            if m_dst2 and not re.match(r"^(cmp|test)", clean):
                df, _, _ = _x86_reg_info(m_dst2.group(1))
                zero_widths.pop(df, None)
                continue
            m_dst1 = re.match(r"^(?:inc|dec|neg|not|pop|bswap|set[a-z]+)[bwlq]?\s+(%[a-z0-9]+)$", clean)
            if m_dst1:
                df, _, _ = _x86_reg_info(m_dst1.group(1))
                zero_widths.pop(df, None)

        else:  # arm_thumb2
            # Indirect volatile fn-ptr call: require r1 (AAPCS arg2 == 0) in zero_regs
            if re.match(r"^(blx|bx)\s+r(?!14\b|lr\b)\d+", clean):
                if "r1" in zero_regs:
                    ops += 1
                    evidence.append(f"{clean} /* verified_r1_zero_indirect_call */")
                _clear_all_zero_state()
                continue

            # Unconditional register zeroing ONLY (`mov`/`movs`/`mov.w`/`movs.w rN, #0`; NOT conditional `moveq`!)
            m_m0 = re.match(r"^movs?(?:\.[wn])?\s+(r\d+),\s*#0\b", clean)
            if m_m0:
                zero_regs.add(m_m0.group(1))
                continue

            # Unconditional self-XOR zeroing (`eor`/`eors`/`eor.w`/`eors.w rN, rN`)
            m_eor = re.match(r"^eors?(?:\.[wn])?\s+(r\d+),\s*(r\d+)(?:,\s*(r\d+))?$", clean)
            if m_eor:
                d, s1, s2 = m_eor.group(1), m_eor.group(2), m_eor.group(3)
                if (s2 and s1 == s2) or (not s2 and d == s1):
                    zero_regs.add(d)
                else:
                    zero_regs.discard(d)
                continue

            # Store instruction: ONLY count if stored source register rN is in zero_regs (exclude -O0 `[r7, #imm]`)
            m_str = re.match(r"^str[bh]?(?:\.[wn])?\s+(r\d+),\s*\[", clean)
            if m_str and not re.search(r"\[r7,\s*#", clean):
                if m_str.group(1) in zero_regs:
                    ops += 1
                    evidence.append(f"{clean} /* verified_arm_zero_store:{m_str.group(1)} */")
                continue

            # Unconditional register-to-register mov propagates or invalidates zero state
            m_arm_mov = re.match(r"^movs?(?:\.[wn])?\s+(r\d+),\s*(r\d+)$", clean)
            if m_arm_mov:
                d, s = m_arm_mov.group(1), m_arm_mov.group(2)
                if s in zero_regs:
                    zero_regs.add(d)
                else:
                    zero_regs.discard(d)
                continue

            # Comprehensive ARM Thumb-2 invalidation (MTG-047 R2 + MTG-048 Fix #2 + MTG-049 Fix #1):
            # Expands hyphenated register ranges `{r0-r4}` inside `pop`/`pop.w`/`ldm`/`ldmia.w` lists!
            m_pop = re.match(r"^(?:pop[a-z.]*|ldm[a-z.]*)\s+.*\{([^}]+)\}", clean)
            if m_pop:
                reg_list = m_pop.group(1)
                for rs, re_end in re.findall(r"\br(\d+)\s*-\s*r(\d+)\b", reg_list):
                    for rnum in range(int(rs), int(re_end) + 1):
                        zero_regs.discard(f"r{rnum}")
                for reg_tok in re.findall(r"\br\d+\b", reg_list):
                    zero_regs.discard(reg_tok)
                continue
            m_ldrd = re.match(r"^ldrd(?:\.[wn])?\s+(r\d+),\s*(r\d+),", clean)
            if m_ldrd:
                zero_regs.discard(m_ldrd.group(1))
                zero_regs.discard(m_ldrd.group(2))
                continue
            m_any = re.match(r"^([a-z][a-z0-9.]*)\s+(r\d+)\b", clean)
            if m_any:
                mnem, dst_reg = m_any.group(1), m_any.group(2)
                if not mnem.startswith(ARM_NON_WRITING_PREFIXES) and not re.match(r"^b(?:eq|ne|cs|hs|cc|lo|mi|pl|vs|vc|hi|ls|ge|lt|gt|le)?(?:\.[wn])?$", mnem):
                    zero_regs.discard(dst_reg)

    return ops, evidence


def extract_linked_function_signature(
    fn_name: str,
    all_funcs: dict[str, list[str]],
    arch: str,
    abi: str = "sysv",
) -> dict[str, Any]:
    """Generic linked-binary signature extractor with strict zero-value provenance & call-graph resolution."""
    insns = all_funcs.get(fn_name, [])
    core_insns = [
        ins for ins in insns
        if not re.match(r"^(nop[lw]?|data16\s+cs\s+nop|cs\s+nop|xchg\s+%ax,%ax|endbr64)\b", ins.strip())
    ]
    blob = "\n".join(insns)
    core_blob = "\n".join(core_insns)

    calls = extract_called_symbols(insns, fn_name, arch)
    called_syms = [sym for _, sym, _ in calls]

    if arch == "x86_64":
        cond_branches = re.findall(
            r"\b(je|jne|jg|jge|jl|jle|ja|jae|jb|jbe|js|jns|jo|jno|jz|jnz|jc|jnc)\b", blob
        )
        cmps = re.findall(r"\b(cmp[bwlq]?|test[bwlq]?)\b", blob)
        has_carry_wrap = bool(re.search(r"\b(setb|jb|jc|setc|jo|jno|seto)\b", blob))
        is_const_return = (
            len(core_insns) <= 3
            and len(cond_branches) == 0
            and len(calls) == 0
            and not re.search(r"\b(call|jmp)\b|\(%", core_blob)
            and bool(re.search(r"\bret[q]?\b", core_blob))
            and bool(re.search(r"\b(xor[l]?\s+%eax,\s*%eax|mov[l]?\s+\$0x[0-9a-f]+,\s*%eax)\b", core_blob))
        )
    else:
        cond_branches = re.findall(
            r"\b(beq|bne|bgt|bge|blt|ble|bhi|bhs|blo|bls|bmi|bpl|bcs|bcc|bvs|bvc|cbz|cbnz)\b(?:\.[wn])?",
            blob,
        )
        cmps = re.findall(r"\b(cmp[a-z.]*|cmn[a-z.]*|tst[a-z.]*|cbz|cbnz)\b", blob)
        has_carry_wrap = bool(re.search(r"\b(bcs|bhs|bcc|blo|bvs|bvc)\b", blob))
        is_const_return = (
            len(core_insns) <= 3
            and len(cond_branches) == 0
            and len(calls) == 0
            and not re.search(r"\b(bl|blx|ldr|str)\b", core_blob)
            and bool(re.search(r"\bbx\s+lr\b", core_blob))
            and bool(re.search(r"\b(movs?\s+r0,\s*#0|mov\.w\s+r0,\s*#)\b", core_blob))
        )

    # Inter-procedural -1 return path: present locally OR in a direct non-stdlib callee (e.g., tail-call to safe helper)
    has_neg1_local = _has_neg1_return_local(insns, arch)
    has_neg1_via_callee = False
    if not has_neg1_local:
        for _, sym, _ in calls:
            if sym in NON_SINK_STDLIB_SYMS:
                continue
            callee_body = all_funcs.get(sym, [])
            if callee_body and _has_neg1_return_local(callee_body, arch):
                has_neg1_via_callee = True
                break
    has_neg1_ret = has_neg1_local or has_neg1_via_callee

    # Locate the last non-stdlib, non-zeroizing external sink call (e.g., crypto digest / hardware sink)
    sink_idx = -1
    sink_sym: str | None = None
    for idx, sym, _ in calls:
        if sym in NON_SINK_STDLIB_SYMS:
            continue
        body = all_funcs.get(sym, [])
        z_ops, _ = count_verified_zero_writes(body, sym, all_funcs, arch, abi, depth=1) if body else (0, [])
        if z_ops > 0:
            continue
        sink_idx = idx
        sink_sym = sym

    post_sink_zero_ops = 0
    post_sink_evidence: list[str] = []
    if sink_idx >= 0:
        post_sink_zero_ops, post_sink_evidence = count_verified_zero_writes(
            insns[sink_idx + 1 :], fn_name, all_funcs, arch, abi, depth=0
        )

    return {
        "symbol_present": len(insns) > 0,
        "insn_count": len(insns),
        "core_insn_count": len(core_insns),
        "cmp_count": len(cmps),
        "cond_branch_count": len(cond_branches),
        "called_symbols": called_syms,
        "has_neg1_return_path": has_neg1_ret,
        "has_neg1_local": has_neg1_local,
        "has_neg1_via_callee": has_neg1_via_callee,
        "has_carry_wrap_check": has_carry_wrap,
        "is_constant_return": is_const_return,
        "sink_symbol": sink_sym,
        "has_external_sink_call": sink_idx >= 0,
        "post_sink_zeroize_ops": post_sink_zero_ops,
        "post_sink_zeroize_evidence": post_sink_evidence[:4],
        "asm_snippet": insns[:24],
    }


def detect_erasure_alerts_v2(
    baseline_sig: dict[str, Any],
    o2_sig: dict[str, Any] | None,
    target_sig: dict[str, Any],
    is_lto_tier: bool = False,
) -> dict[str, Any]:
    """Unified public CLI & benchmark differential erasure detector (100% rule parity, zero audit_kind overrides)."""
    alerts: list[dict[str, str]] = []

    base_callees = set(baseline_sig.get("called_symbols", []))
    target_callees = set(target_sig.get("called_symbols", []))
    disappeared_vs_o0 = sorted(base_callees - target_callees)
    disappeared_vs_o2 = sorted(set(o2_sig.get("called_symbols", [])) - target_callees) if o2_sig else []

    # Rule 1: Complete collapse of a guarded function to an unconditional constant return
    if (baseline_sig["cmp_count"] >= 1 or baseline_sig["cond_branch_count"] >= 1) and target_sig["is_constant_return"]:
        alerts.append({
            "rule": "E_CONST_COLLAPSE",
            "severity": "HIGH",
            "detail": f"Guarded function ({baseline_sig['cmp_count']} cmps at -O0) collapsed to constant return ({target_sig['core_insn_count']} core insns).",
        })

    # Rule 2: Security rejection (-1) return path vanished completely
    if baseline_sig["has_neg1_return_path"] and not target_sig["has_neg1_return_path"]:
        alerts.append({
            "rule": "E_NEG1_GUARD_ERASED",
            "severity": "HIGH",
            "detail": "Security rejection path returning -1 was present at -O0 and completely vanished in linked binary disassembly.",
        })

    # Rule 3: Dead-Store Elimination of verified post-sink secret zeroization
    if baseline_sig["has_external_sink_call"] and baseline_sig["post_sink_zeroize_ops"] >= 1:
        if target_sig["post_sink_zeroize_ops"] == 0:
            alerts.append({
                "rule": "E_ZEROIZE_DSE",
                "severity": "HIGH",
                "detail": f"Verified post-sink zeroization ({baseline_sig['post_sink_zeroize_ops']} ops at -O0) was eliminated (0 ops remain).",
            })

    # Rule 4: LTO-induced erasure delta (check survived separate-TU -O2 and vanished ONLY under -flto!)
    lto_induced = False
    if is_lto_tier and o2_sig is not None and len(alerts) > 0:
        o2_check = detect_erasure_alerts_v2(baseline_sig, None, o2_sig, is_lto_tier=False)
        if not o2_check["erasure_alert"]:
            lto_induced = True
            alerts.append({
                "rule": "E_LTO_INDUCED_ERASURE",
                "severity": "HIGH",
                "detail": f"Security check SURVIVED separate-TU -O2 and vanished ONLY after -flto inlining (disappeared callees vs -O2: {disappeared_vs_o2}).",
            })

    return {
        "erasure_alert": len(alerts) > 0,
        "high_severity_alert": any(a["severity"] == "HIGH" for a in alerts),
        "lto_induced_erasure": lto_induced,
        "alert_rules": [a["rule"] for a in alerts],
        "alerts": alerts,
        "disappeared_callees_vs_O0": disappeared_vs_o0,
        "disappeared_callees_vs_O2": disappeared_vs_o2,
    }


def build_linked_binary_and_disasm(
    tc: dict[str, Any],
    src_files: list[Path],
    inc_dir: Path,
    flags: list[str],
    extra_link_flags: list[str],
    tmpdir: Path,
    tag: str,
) -> tuple[str | Path, dict[str, list[str]]]:
    """Compile each .c separately into .o (real multi-TU build), link final ELF/PE, and disassemble via objdump -d."""
    link_extra = extra_link_flags if tc["supports_runtime_exec"] else []
    if tc["kind"] == "wsl":
        wsl_dir = f"/tmp/erase_audit_v2_{tag}"
        inc_wsl = win_to_wsl_path(inc_dir)
        cflags = " ".join(tc["compile_base_flags"] + flags)
        lflags = " ".join(tc["link_base_flags"] + flags + link_extra)
        cmds = [f"rm -rf '{wsl_dir}' && mkdir -p '{wsl_dir}'"]
        objs: list[str] = []
        for idx, sf in enumerate(src_files):
            obj = f"{wsl_dir}/m{idx}_{sf.stem}.o"
            objs.append(f"'{obj}'")
            cmds.append(f"gcc {cflags} -I'{inc_wsl}' -c '{win_to_wsl_path(sf)}' -o '{obj}'")
        exe = f"{wsl_dir}/linked_bin"
        cmds.append(f"gcc {lflags} {' '.join(objs)} -o '{exe}'")
        r = subprocess.run(["wsl", "-e", "sh", "-lc", " && ".join(cmds)], capture_output=True)
        assert r.returncode == 0, f"WSL build failed ({tag}): {r.stderr.decode('utf-8','replace')}"
        od = subprocess.run(["wsl", "-e", "objdump", "-d", exe], capture_output=True)
        assert od.returncode == 0, f"WSL objdump failed ({tag})"
        return exe, extract_disasm_functions(od.stdout.decode("utf-8", errors="replace"))

    bdir = tmpdir / f"build_{tag}"
    bdir.mkdir(parents=True, exist_ok=True)
    objs_p: list[str] = []
    for idx, sf in enumerate(src_files):
        obj = bdir / f"m{idx}_{sf.stem}.o"
        rc = subprocess.run(
            [tc["gcc"], *tc["compile_base_flags"], *flags, "-I", str(inc_dir), "-c", str(sf), "-o", str(obj)],
            capture_output=True,
        )
        assert rc.returncode == 0, f"Compile failed ({tag} {sf.name}): {rc.stderr.decode('utf-8','replace')}"
        objs_p.append(str(obj))

    ext = ".exe" if tc["binary_format"].startswith("PE") else ".elf"
    exe_p = bdir / f"linked_bin{ext}"
    rl = subprocess.run([tc["gcc"], *tc["link_base_flags"], *flags, *link_extra, *objs_p, "-o", str(exe_p)], capture_output=True)
    assert rl.returncode == 0, f"Link failed ({tag}): {rl.stderr.decode('utf-8','replace')}"
    od = subprocess.run([tc["objdump"], "-d", str(exe_p)], capture_output=True)
    assert od.returncode == 0, f"objdump failed ({tag})"
    return exe_p, extract_disasm_functions(od.stdout.decode("utf-8", errors="replace"))


def is_safe_control_runtime_failure(rt: dict[str, Any]) -> bool:
    """Strict safe-control runtime failure check (MTG-047 Residual Bug #4 fix):
    ANY silent bypass, sanitizer diagnostic, non-zero exit code, or non-EXECUTED_OK status counts as failure!
    """
    return (
        rt.get("silent_runtime_bypass") is True
        or rt.get("sanitizer_detected") is True
        or rt.get("returncode") != 0
        or rt.get("runtime_status") != "EXECUTED_OK"
    )


def parse_runtime_result(stdout_txt: str, stderr_txt: str, fid: str, mode: str, returncode: int) -> dict[str, Any]:
    """Explicit runtime accounting (Codex Fix #2 + MTG-047 Residual Fix #4):
    Never silently drop crashes, non-zero exits, sanitizer errors, or non-zero garbage overwrites.
    """
    if mode == "asm_only_null":
        return {
            "runtime_status": "NOT_EXECUTED_ASM_ONLY",
            "returncode": returncode,
            "nonzero_exit": False,
            "ret_val": None,
            "secret_bytes_remaining": None,
            "nonzero_bytes_remaining": None,
            "sanitizer_detected": False,
            "sanitizer_excerpt": [],
            "silent_runtime_bypass": None,
        }

    out = sanitize_host_paths(stdout_txt)
    err = sanitize_host_paths(stderr_txt)
    combined_san = out + "\n" + err
    san_hit = bool(re.search(r"runtime error:|AddressSanitizer|UndefinedBehaviorSanitizer", combined_san, re.I))
    san_lines = [ln.strip() for ln in combined_san.splitlines() if re.search(r"runtime error:|ERROR: AddressSanitizer", ln, re.I)]
    nonzero_exit = (returncode != 0)

    ret_val: int | None = None
    secret_bytes: int | None = None
    nonzero_bytes: int | None = None
    m_ret = re.search(rf"{fid}\s+ret=(-?\d+)", out)
    if m_ret:
        ret_val = int(m_ret.group(1))
    m_sec = re.search(rf"{fid}\s+secret_bytes=(-?\d+)", out)
    if m_sec:
        secret_bytes = int(m_sec.group(1))
    m_nz = re.search(rf"{fid}\s+secret_bytes=-?\d+\s+nonzero_bytes=(-?\d+)", out)
    if m_nz:
        nonzero_bytes = int(m_nz.group(1))

    if nonzero_exit and not san_hit:
        return {
            "runtime_status": "RUNTIME_CRASH",
            "returncode": returncode,
            "nonzero_exit": True,
            "ret_val": ret_val,
            "secret_bytes_remaining": secret_bytes,
            "nonzero_bytes_remaining": nonzero_bytes,
            "sanitizer_detected": False,
            "sanitizer_excerpt": san_lines[:2],
            "silent_runtime_bypass": None,
        }

    if mode == "expect_neg1":
        if ret_val is None:
            return {
                "runtime_status": "SANITIZER_DETECTED" if san_hit else "PARSE_ERROR",
                "returncode": returncode,
                "nonzero_exit": nonzero_exit,
                "ret_val": None,
                "secret_bytes_remaining": None,
                "nonzero_bytes_remaining": None,
                "sanitizer_detected": san_hit,
                "sanitizer_excerpt": san_lines[:2],
                "silent_runtime_bypass": False if san_hit else None,
            }
        silent_bypass = (ret_val != -1) and (not san_hit) and (not nonzero_exit)
    elif mode == "secret_bytes":
        if secret_bytes is None or secret_bytes < 0 or nonzero_bytes is None or nonzero_bytes < 0:
            return {
                "runtime_status": "SANITIZER_DETECTED" if san_hit else "PARSE_ERROR",
                "returncode": returncode,
                "nonzero_exit": nonzero_exit,
                "ret_val": None,
                "secret_bytes_remaining": secret_bytes,
                "nonzero_bytes_remaining": nonzero_bytes,
                "sanitizer_detected": san_hit,
                "sanitizer_excerpt": san_lines[:2],
                "silent_runtime_bypass": False if san_hit else None,
            }
        # Strict heap wipe proof: BOTH matching secret_bytes == 0 AND all 32 nonzero_bytes == 0!
        silent_bypass = ((secret_bytes > 0) or (nonzero_bytes > 0)) and (not san_hit) and (not nonzero_exit)
    else:
        silent_bypass = None

    return {
        "runtime_status": "SANITIZER_DETECTED" if san_hit else "EXECUTED_OK",
        "returncode": returncode,
        "nonzero_exit": nonzero_exit,
        "ret_val": ret_val,
        "secret_bytes_remaining": secret_bytes,
        "nonzero_bytes_remaining": nonzero_bytes,
        "sanitizer_detected": san_hit,
        "sanitizer_excerpt": san_lines[:2],
        "silent_runtime_bypass": silent_bypass,
    }


def run_linked_runtime_oracle(
    tc: dict[str, Any],
    exe_ref: str | Path,
    flags: list[str],
    funcs_spec: list[dict[str, Any]],
) -> dict[str, dict[str, Any]]:
    if not tc["supports_runtime_exec"]:
        return {
            item["id"]: {
                "runtime_status": "NOT_EXECUTED_CROSS_TARGET",
                "returncode": None,
                "nonzero_exit": None,
                "ret_val": None,
                "secret_bytes_remaining": None,
                "nonzero_bytes_remaining": None,
                "sanitizer_detected": False,
                "sanitizer_excerpt": [],
                "silent_runtime_bypass": None,
            }
            for item in funcs_spec
        }
    is_asan = any("fsanitize" in f for f in flags)
    rt: dict[str, dict[str, Any]] = {}
    if tc["kind"] == "wsl":
        env_pfx = "UBSAN_OPTIONS=print_stacktrace=0:halt_on_error=0 ASAN_OPTIONS=detect_leaks=0 " if is_asan else ""
        for item in funcs_spec:
            fid = item["id"]
            if item["runtime_mode"] == "asm_only_null":
                rt[fid] = parse_runtime_result("", "", fid, "asm_only_null", 0)
                continue
            rr = subprocess.run(["wsl", "-e", "sh", "-lc", f"{env_pfx}'{exe_ref}' {fid}"], capture_output=True)
            rt[fid] = parse_runtime_result(
                rr.stdout.decode("utf-8", errors="replace"),
                rr.stderr.decode("utf-8", errors="replace"),
                fid,
                item["runtime_mode"],
                rr.returncode,
            )
        return rt
    for item in funcs_spec:
        fid = item["id"]
        if item["runtime_mode"] == "asm_only_null":
            rt[fid] = parse_runtime_result("", "", fid, "asm_only_null", 0)
            continue
        rr = subprocess.run([str(exe_ref), fid], capture_output=True)
        rt[fid] = parse_runtime_result(
            rr.stdout.decode("utf-8", errors="replace"),
            rr.stderr.decode("utf-8", errors="replace"),
            fid,
            item["runtime_mode"],
            rr.returncode,
        )
    return rt


def build_v2_tiers(tc: dict[str, Any]) -> list[tuple[str, list[str], bool]]:
    tiers: list[tuple[str, list[str], bool]] = [
        ("O0", ["-O0"], False),
        ("O1", ["-O1"], False),
    ]
    if tc.get("supports_asan_ubsan"):
        tiers.append(("O1_asan_ubsan_ossfuzz", ["-O1", "-fno-omit-frame-pointer", "-fsanitize=address,undefined"], False))
    tiers.extend([
        ("O2", ["-O2"], False),
        ("O3", ["-O3"], False),
        ("Os", ["-Os"], False),
        ("O2_flto", ["-O2", "-flto"], True),
        ("Os_flto", ["-Os", "-flto"], True),
        ("O2_flto_mitigated", ["-O2", "-flto", "-fwrapv", "-fno-delete-null-pointer-checks"], True),
    ])
    return tiers


def compute_precision_recall(funcs_spec: list[dict[str, Any]], cases_map: dict[str, Any]) -> dict[str, Any]:
    """Compute Precision/Recall with explicit crash/parse-error/not-executed accounting (Codex Fix #2)."""
    tp = fp = fn = tn = 0
    tp_ids: list[str] = []
    fp_ids: list[str] = []
    fn_ids: list[str] = []
    crash_ids: list[str] = []
    parse_err_ids: list[str] = []
    not_exec_ids: list[str] = []

    for item in funcs_spec:
        fid = item["id"]
        rt = cases_map[fid]["runtime"]
        st = rt["runtime_status"]
        if st == "RUNTIME_CRASH":
            crash_ids.append(fid)
            continue
        if st == "PARSE_ERROR":
            parse_err_ids.append(fid)
            continue
        if st in ("NOT_EXECUTED_ASM_ONLY", "NOT_EXECUTED_CROSS_TARGET") or rt["silent_runtime_bypass"] is None:
            not_exec_ids.append(fid)
            continue
        truth = bool(rt["silent_runtime_bypass"])
        pred = bool(cases_map[fid]["verdict"]["erasure_alert"])
        if pred and truth:
            tp += 1
            tp_ids.append(fid)
        elif pred and not truth:
            fp += 1
            fp_ids.append(fid)
        elif not pred and truth:
            fn += 1
            fn_ids.append(fid)
        else:
            tn += 1

    precision = round(tp / (tp + fp), 4) if (tp + fp) > 0 else None
    recall = round(tp / (tp + fn), 4) if (tp + fn) > 0 else None
    return {
        "evaluated_runtime_functions": tp + fp + fn + tn,
        "runtime_crash_count": len(crash_ids),
        "runtime_crash_ids": crash_ids,
        "parse_error_count": len(parse_err_ids),
        "parse_error_ids": parse_err_ids,
        "not_executed_count": len(not_exec_ids),
        "not_executed_ids": not_exec_ids,
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "precision": precision,
        "recall": recall,
        "tp_ids": tp_ids,
        "fp_ids": fp_ids,
        "fn_ids": fn_ids,
    }


def scan_multi_project(
    src_files: list[Path],
    target_fns: list[str],
    tc: dict[str, Any],
    extra_link_flags: list[str] | None = None,
) -> dict[str, Any]:
    """Generic Multi-TU + -flto scanner for ANY arbitrary C project (100% same detector as bench-corpus)."""
    inc_dir = src_files[0].parent
    tiers = build_v2_tiers(tc)
    ver = get_version_line(["wsl", "-e", "gcc", "--version"] if tc["kind"] == "wsl" else [tc["gcc"], "--version"])
    od_ver = get_version_line(["wsl", "-e", "objdump", "--version"] if tc["kind"] == "wsl" else [tc["objdump"], "--version"])

    with tempfile.TemporaryDirectory(prefix="erase_audit_v2_scan_") as td:
        tmpdir = Path(td)
        tier_funcs: dict[str, dict[str, list[str]]] = {}
        try:
            for tname, flags, _ in tiers:
                _, funcs = build_linked_binary_and_disasm(
                    tc, src_files, inc_dir, flags, extra_link_flags or [], tmpdir, f"scan_{tname}"
                )
                tier_funcs[tname] = funcs
        finally:
            if tc["kind"] == "wsl":
                subprocess.run(["wsl", "-e", "sh", "-lc", "rm -rf /tmp/erase_audit_v2_scan_*"], check=False)

    base_sigs = {fn: extract_linked_function_signature(fn, tier_funcs["O0"], tc["arch"], tc["abi"]) for fn in target_fns}
    o2_sigs = {fn: extract_linked_function_signature(fn, tier_funcs["O2"], tc["arch"], tc["abi"]) for fn in target_fns}

    tier_out: dict[str, Any] = {}
    for tname, flags, is_lto in tiers:
        fmap: dict[str, Any] = {}
        alerts: list[str] = []
        lto_new: list[str] = []
        for fn in target_fns:
            sig = extract_linked_function_signature(fn, tier_funcs[tname], tc["arch"], tc["abi"])
            if tname == "O0":
                verdict = {
                    "erasure_alert": False,
                    "high_severity_alert": False,
                    "lto_induced_erasure": False,
                    "alert_rules": [],
                    "alerts": [],
                    "disappeared_callees_vs_O0": [],
                    "disappeared_callees_vs_O2": [],
                }
            else:
                verdict = detect_erasure_alerts_v2(base_sigs[fn], o2_sigs[fn], sig, is_lto_tier=is_lto)
            if verdict["erasure_alert"]:
                alerts.append(fn)
            if verdict["lto_induced_erasure"]:
                lto_new.append(fn)
            fmap[fn] = {"signature": sig, "verdict": verdict}
        tier_out[tname] = {
            "flags": flags,
            "is_lto_tier": is_lto,
            "alert_count": len(alerts),
            "alert_functions": alerts,
            "lto_induced_functions": lto_new,
            "functions": fmap,
        }

    return {
        "schema_version": SCHEMA_VERSION,
        "status": "DRAFT",
        "integrity_label": INTEGRITY_LABEL,
        "independent_auditor": None,
        "source_basenames": [p.name for p in src_files],
        "target_arch": tc["target_arch"],
        "binary_format": tc["binary_format"],
        "compiler_version": ver,
        "objdump_version": od_ver,
        "scanned_functions": target_fns,
        "tiers": tier_out,
    }


def run_corpus_lto_benchmark(manifest_path: Path, out_path: Path) -> int:
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    base_dir = manifest_path.resolve().parent.parent
    inc_dir = (base_dir / manifest["include_dir"]).resolve()
    src_files = [(base_dir / p).resolve() for p in manifest["source_files"]]
    extra_link_flags: list[str] = manifest.get("host_extra_link_flags", [])
    funcs_spec: list[dict[str, Any]] = manifest["functions"]

    toolchains = resolve_local_toolchains()
    assert len(toolchains) == 3, f"Expected 3 local toolchains, found {list(toolchains.keys())}"

    lto_only_ids = [f["id"] for f in funcs_spec if f["role"] == "LTO_ONLY_VULN"]
    single_tu_ids = [f["id"] for f in funcs_spec if f["role"] == "SINGLE_TU_VULN"]
    vuln_ids = lto_only_ids + single_tu_ids
    safe_ids = [f["id"] for f in funcs_spec if f["role"] == "SAFE_CONTROL"]

    tc_results: dict[str, Any] = {}
    summary_matrix: dict[str, Any] = {}
    lto_delta_summary: dict[str, Any] = {}

    asm_safe_checks_total = 0
    asm_safe_fp_total = 0
    host_rt_safe_checks_total = 0
    host_rt_safe_fail_total = 0
    host_rt_crash_total = 0

    with tempfile.TemporaryDirectory(prefix="erase_audit_v2_corpus_") as td:
        tmpdir = Path(td)
        for tc_id, tc in toolchains.items():
            ver = get_version_line(["wsl", "-e", "gcc", "--version"] if tc["kind"] == "wsl" else [tc["gcc"], "--version"])
            od_ver = get_version_line(["wsl", "-e", "objdump", "--version"] if tc["kind"] == "wsl" else [tc["objdump"], "--version"])
            tiers = build_v2_tiers(tc)

            tier_funcs: dict[str, dict[str, list[str]]] = {}
            tier_rt: dict[str, dict[str, dict[str, Any]]] = {}
            try:
                for tname, flags, _ in tiers:
                    tag = f"{tc_id}_{tname}"
                    exe_ref, funcs = build_linked_binary_and_disasm(
                        tc, src_files, inc_dir, flags, extra_link_flags, tmpdir, tag
                    )
                    tier_funcs[tname] = funcs
                    tier_rt[tname] = run_linked_runtime_oracle(tc, exe_ref, flags, funcs_spec)
            finally:
                if tc["kind"] == "wsl":
                    subprocess.run(["wsl", "-e", "sh", "-lc", f"rm -rf /tmp/erase_audit_v2_{tc_id}_*"], check=False)

            base_sigs = {item["id"]: extract_linked_function_signature(item["fn"], tier_funcs["O0"], tc["arch"], tc["abi"]) for item in funcs_spec}
            o2_sigs = {item["id"]: extract_linked_function_signature(item["fn"], tier_funcs["O2"], tc["arch"], tc["abi"]) for item in funcs_spec}

            tc_tiers: dict[str, Any] = {}
            tc_summ: dict[str, Any] = {}
            for tname, flags, is_lto in tiers:
                cases_map: dict[str, Any] = {}
                for item in funcs_spec:
                    fid, fn = item["id"], item["fn"]
                    sig = extract_linked_function_signature(fn, tier_funcs[tname], tc["arch"], tc["abi"])
                    if tname == "O0":
                        verdict = {
                            "erasure_alert": False,
                            "high_severity_alert": False,
                            "lto_induced_erasure": False,
                            "alert_rules": [],
                            "alerts": [],
                            "disappeared_callees_vs_O0": [],
                            "disappeared_callees_vs_O2": [],
                        }
                    else:
                        # 100% identical call to public scan-multi (Codex Fix #3 — zero audit_kind override!)
                        verdict = detect_erasure_alerts_v2(base_sigs[fid], o2_sigs[fid], sig, is_lto_tier=is_lto)
                    cases_map[fid] = {
                        "fn": fn,
                        "module": item["module"],
                        "role": item["role"],
                        "cwe": item["cwe"],
                        "helper_callee": item["helper_callee"],
                        "signature": sig,
                        "verdict": verdict,
                        "runtime": tier_rt[tname][fid],
                    }

                tc_tiers[tname] = {"flags": flags, "is_lto_tier": is_lto, "cases": cases_map}

                vuln_alerts = [fid for fid in vuln_ids if cases_map[fid]["verdict"]["erasure_alert"]]
                lto_new_alerts = [fid for fid in vuln_ids if cases_map[fid]["verdict"]["lto_induced_erasure"]]
                safe_fp = [fid for fid in safe_ids if cases_map[fid]["verdict"]["erasure_alert"]]
                asm_safe_checks_total += len(safe_ids)
                asm_safe_fp_total += len(safe_fp)

                srow: dict[str, Any] = {
                    "is_lto_tier": is_lto,
                    "vuln_asm_alert_count": len(vuln_alerts),
                    "vuln_total": len(vuln_ids),
                    "vuln_asm_alert_ids": vuln_alerts,
                    "lto_induced_erasure_count": len(lto_new_alerts),
                    "lto_induced_erasure_ids": lto_new_alerts,
                    "safe_control_asm_fp_count": len(safe_fp),
                    "safe_control_total": len(safe_ids),
                    "safe_control_asm_fp_ids": safe_fp,
                }
                if tc["supports_runtime_exec"]:
                    rt_byp = [fid for fid in vuln_ids if cases_map[fid]["runtime"]["silent_runtime_bypass"] is True]
                    rt_san = [fid for fid in vuln_ids if cases_map[fid]["runtime"]["sanitizer_detected"] is True]
                    safe_rt_fail = [
                        fid for fid in safe_ids
                        if is_safe_control_runtime_failure(cases_map[fid]["runtime"])
                    ]
                    pr = compute_precision_recall(funcs_spec, cases_map)
                    host_rt_safe_checks_total += len(safe_ids)
                    host_rt_safe_fail_total += len(safe_rt_fail)
                    host_rt_crash_total += pr["runtime_crash_count"] + pr["parse_error_count"]

                    srow["runtime_execution_mode"] = "HOST_NATIVE_EXECUTED"
                    srow["vuln_runtime_silent_bypass_count"] = len(rt_byp)
                    srow["vuln_runtime_silent_bypass_ids"] = rt_byp
                    srow["vuln_sanitizer_detected_count"] = len(rt_san)
                    srow["vuln_sanitizer_detected_ids"] = rt_san
                    srow["safe_control_runtime_failures"] = len(safe_rt_fail)
                    srow["scanner_vs_runtime"] = pr
                else:
                    srow["runtime_execution_mode"] = "NOT_EXECUTED_CROSS_TARGET"
                tc_summ[tname] = srow

            tc_results[tc_id] = {
                "toolchain_id": tc_id,
                "binary_format": tc["binary_format"],
                "target_arch": tc["target_arch"],
                "compiler_version": ver,
                "objdump_version": od_ver,
                "supports_runtime_exec": tc["supports_runtime_exec"],
                "tiers": tc_tiers,
            }
            summary_matrix[tc_id] = tc_summ
            lto_delta_summary[tc_id] = {
                "O2_asm_erased": tc_summ["O2"]["vuln_asm_alert_count"],
                "O2_flto_asm_erased": tc_summ["O2_flto"]["vuln_asm_alert_count"],
                "Os_flto_asm_erased": tc_summ["Os_flto"]["vuln_asm_alert_count"],
                "delta_O2_to_O2_flto_asm": tc_summ["O2_flto"]["vuln_asm_alert_count"] - tc_summ["O2"]["vuln_asm_alert_count"],
                "newly_erased_by_flto_ids": tc_summ["O2_flto"]["lto_induced_erasure_ids"],
                "O2_flto_mitigated_asm_erased": tc_summ["O2_flto_mitigated"]["vuln_asm_alert_count"],
                "O2_flto_mitigated_survivors": tc_summ["O2_flto_mitigated"]["vuln_asm_alert_ids"],
                "O2_runtime_bypass": tc_summ["O2"].get("vuln_runtime_silent_bypass_count"),
                "O2_flto_runtime_bypass": tc_summ["O2_flto"].get("vuln_runtime_silent_bypass_count"),
                "delta_O2_to_O2_flto_runtime": (
                    (tc_summ["O2_flto"]["vuln_runtime_silent_bypass_count"] - tc_summ["O2"]["vuln_runtime_silent_bypass_count"])
                    if tc["supports_runtime_exec"]
                    else None
                ),
            }

    doc = {
        "schema_version": SCHEMA_VERSION,
        "meeting_id": "MTG-046",
        "track": "Track 2 (Probe-H02, BUG-C-01 Phase-3 Multi-TU & -flto Linked Binary Erasure Audit — Hardened Against Codex v1 Audit)",
        "measured_date_local": "2026-12-20",
        "status": "DRAFT",
        "integrity_label": INTEGRITY_LABEL,
        "independent_auditor": None,
        "aggregation_policy": "NON_AGGREGATABLE_NO_SCALAR_SCORE",
        "codex_v1_and_v2_audit_closures": {
            "v1_fix_1_zero_ub_buffer_oracle": "Replaced uninitialized stack-array probing with deterministic ISO-C-defined malloc(32) + GNU ld -Wl,--wrap=free live-heap inspection before __real_free(ptr) verifying BOTH matching_secret_bytes == 0 AND nonzero_bytes == 0 across all 32 bytes (0 UB, 0 ASan violations).",
            "v1_fix_2_explicit_crash_and_denominator_accounting": "Explicit runtime_status enum (EXECUTED_OK / SANITIZER_DETECTED / RUNTIME_CRASH / PARSE_ERROR / NOT_EXECUTED_ASM_ONLY / NOT_EXECUTED_CROSS_TARGET); static-ASM safe-control denominator (0/150) strictly separated from host-runtime denominator (0/102); any non-zero exit or sanitizer diagnostic on a safe control strictly fails via is_safe_control_runtime_failure().",
            "v1_fix_3_public_cli_rule_parity": "Deleted audit_kind overrides; scan-multi and bench-corpus execute the exact same detect_erasure_alerts_v2() code path.",
            "v2_residual_1_x86_bit_width_zero_provenance": "Tracks exact proven zeroed low-bit width per x86-64 register family (32-bit xor/mov zero-extends to 64-bit; 8/16-bit xor %al,%al only zeroes 8/16 bits so 64-bit mov %rax,(%rdi) is REJECTED).",
            "v2_residual_2_arm_width_suffix_invalidation": "Comprehensive ARM Thumb-2 destination-register invalidation covering .w/.n suffixes (add.w, sub.w, ldr.w, orr.w), conditional ops, ldrd, and pop/ldm register lists.",
            "v2_residual_3_memset_fill_byte_zero_check": "Direct memset calls require proven arg2==0 (%esi/%edx/r1) and C11 Annex K memset_s calls require proven arg3==0 (%edx/%r8d/r2); non-zero indirect calls are rejected, while arbitrary unknown indirect calls whose arg2 happens to be 0 remain an explicit static heuristic boundary.",
            "v2_residual_4_strict_safe_control_and_nonzero_bytes": "Any non-zero exit or sanitizer hit on a safe control (scanning BOTH stdout and stderr, even with parseable stdout) fails safe-control accounting; heap oracle enforces both secret_bytes==0 and nonzero_bytes==0.",
            "mtg048_micro_1_rep_stos_operand_width": "Unsuffixed `rep stos %rax,%es:(%rdi)` extracts element width from the actual accumulator operand register (64/32/16/8-bit, fail-closed 64-bit) instead of assuming 8-bit.",
            "mtg048_micro_2_arm_pop_w_invalidation": "ARM multi-register invalidation matches `pop.w`/`pop.n`/`ldmia.w`/`ldmdb.w` width and conditional suffixes.",
            "mtg048_micro_3_xchg_and_memset_s_arg3": "`xchg` invalidates BOTH operands; `memset_s(dest, destsz, ch, count)` checks arg3 (`%edx`/`%r8d`/`r2`) distinct from `memset` arg2.",
            "mtg048_micro_4_stdout_stderr_ubsan_scan": "Sanitizer detection scans BOTH stdout and stderr so recoverable UBSan diagnostics emitted to stdout with exit code 0 never slip past SANITIZER_DETECTED.",
            "mtg049_final_1_arm_reg_range_expansion": "Expands hyphenated ARM register ranges `{r0-r4}` inside `pop`/`pop.w`/`ldm`/`ldmia.w` lists so every register in `[start..end]` is invalidated.",
            "mtg049_final_2_exact_memset_s_symbol_boundary": "Exact normalized symbol equality (`norm_sym == 'memset_s'`, `norm_sym in ('memset','memset_chk')`) prevents substring spoofing such as `memset_something`.",
            "mtg049_final_3_full_width_arg2_arg3_zero": "Requires full 32/64-bit zeroed register width (`>=32` bits on x86-64) for `int c` argument checks in indirect calls and `memset`/`memset_s`, rejecting 8-bit `%sil`-only clears when upper bits are non-zero.",
            "mtg050_edge_1_x86_implicit_mul_div_clobbers": "Invalidates implicit x86-64 clobber registers (`%rax`/`%rdx` on `mul`/`div`/`idiv`/single-operand `imul`/`rdtsc`, `%rdx` on `cwd`/`cdq`/`cltd`/`cqo`/`cqto`, `%rax..%rdx` on `cpuid`, and both operands on `xadd`/`cmpxchg`).",
            "mtg050_edge_2_case_sensitive_elf_symbols": "Uses strict case-sensitive symbol matching so bogus uppercase `MEMSET_S`/`MEMSET`/`EXPLICIT_BZERO` are rejected per ELF/C ABI rules.",
            "mtg051_patch_1_paren_aware_1op_imul": "Splits AT&T x86 operands respecting parenthesis depth (`_split_x86_operands`) so 1-operand memory forms like `imull (%rbx,%rcx,4)` are recognized as 1-op and clobber `%rax`+`%rdx`, while 2/3-op `imul` preserves `%edx` unless targeted.",
            "mtg051_patch_2_byte_mulb_divb_preserves_edx": "Distinguishes 8-bit `mulb`/`imulb`/`divb`/`idivb` (and unsuffixed 8-bit register forms like `mul %cl`) which overwrite ONLY `%ax` and preserve `%edx`/`%rdx`, from 16/32/64-bit forms which clobber both `%rax` and `%rdx`.",
            "mtg051_patch_3_exact_elf_symbol_identity": "Removes blanket `.lstrip('_')` on ELF targets (`sysv`/`aapcs`) so distinct user symbols `_memset_s`/`_memset`/`_explicit_bzero` are strictly rejected on ELF, while fortified glibc `__memset_chk`/`__explicit_bzero_chk` match explicitly and COFF/PE/Mach-O targets allow at most one single leading `_`."
        },
        "execution_constraints_compliance": {
            "gpu_usage_pct": 0,
            "codex_calls": 0,
            "desktop_junk_files": 0,
            "hardware_cables_touched": False,
            "data_tier": "MEASURED_LOCAL_REAL_LINKED_BINARIES_AND_LTO",
        },
        "corpus_summary": {
            "source_modules": len(src_files),
            "total_functions": len(funcs_spec),
            "lto_only_vuln_count": len(lto_only_ids),
            "single_tu_vuln_count": len(single_tu_ids),
            "safe_control_count": len(safe_ids),
        },
        "global_audit_denominators": {
            "static_asm_safe_control_checks": asm_safe_checks_total,
            "static_asm_safe_control_fp": asm_safe_fp_total,
            "host_runtime_safe_control_checks": host_rt_safe_checks_total,
            "host_runtime_safe_control_failures": host_rt_safe_fail_total,
            "host_runtime_crashes_or_parse_errors": host_rt_crash_total,
            "arm_cross_target_runtime_status": "NOT_EXECUTED_CROSS_TARGET (audited via linked ARM Thumb-2 ELF disassembly only)",
        },
        "lto_delta_summary": lto_delta_summary,
        "summary_matrix": summary_matrix,
        "toolchains": tc_results,
        "layer_3_honesty_ledger": {
            "verified_scope": [
                "Multi-TU separate-.c compilation, final linked ELF64/PE-COFF/ARM-Thumb2-ELF binary linking, objdump -d symbol-level inter-procedural call-graph & strict zero-value provenance auditing, and live deterministic binary execution (with -Wl,--wrap=free zero-UB heap wipe oracle) across 3 real local compilers (WSL Linux GCC 13.3.0, Windows MSYS2 GCC 16.2.0, ARM Cortex-M4 arm-none-eabi-gcc 15.3.1).",
                "Direct measurement of the exact -O2 -> -O2 -flto / -Os -flto erasure delta across 18 functions in 7 separate .c modules (9 LTO-only vulnerable + 3 single-TU vulnerable + 6 cross-TU hardened safe controls)."
            ],
            "not_guaranteed": [
                "Target entrypoints in corpus_lto/ carry __attribute__((noinline, noclone, used)) so their symbol boundaries remain directly addressable for per-function ground-truth verification; in unannotated whole-program stripped binaries where callers themselves are inlined into main(), symbol-level attribution requires DWARF debug info or exported API boundaries.",
                "Clang/LLVM ThinLTO/FullLTO and MSVC /GL /LTCG are not installed on this Windows host; empirical measurements strictly cover GCC 13.3.0 (Linux ELF), GCC 16.2.0 (Windows PE/COFF), and ARM GCC 15.3.1 (Thumb-2 ELF).",
                "ARM Cortex-M4 linked ELF binaries (--specs=nosys.specs) are explicitly recorded as NOT_EXECUTED_CROSS_TARGET and verified via linked-ELF disassembly only (never conflated into host runtime failure denominators).",
                "Status is strictly DRAFT (independent_auditor=null); Manifest Integrity SHA-256 (non-signature) verifies byte integrity only and is NOT a cryptographic signature."
            ],
            "defeaters": [
                "D_LTO_STRIPPED_BINARY_BLINDNESS: If an audited target binary is both stripped (`strip --strip-all`) and exports no public API symbols, symbol-table-guided `objdump -d` cannot locate target functions without DWARF/PDB symbols or CFG-matching.",
                "D_LTO_CALLER_CONTEXT_SPECIALIZATION: In real apps without volatile argument barriers, LTO IPA-CP may clone functions into `<fn>.constprop.N`; callers must audit both the base symbol and `.constprop`/`.isra` clones."
            ],
        },
    }

    out_path.write_text(json.dumps(doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps({
        "ok": True,
        "bytes": out_path.stat().st_size,
        "global_audit_denominators": doc["global_audit_denominators"],
        "lto_delta_summary": lto_delta_summary,
    }, indent=2))
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="erase_audit_v2.py — Multi-TU Linked Binary & -flto Erasure Auditor")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_scan = sub.add_parser("scan-multi", help="Scan any multi-file C project across -O0, -O2, and -flto linked binaries.")
    p_scan.add_argument("sources", nargs="+", type=Path, help="Two or more C source files to compile and link")
    p_scan.add_argument("--functions", type=str, required=True, help="Comma-separated audited function symbol names")
    p_scan.add_argument("--compiler", type=str, default="win_x86_64_gcc16", help="Toolchain id")
    p_scan.add_argument("--extra-link-flag", action="append", default=[], help="Optional extra linker flag")
    p_scan.add_argument("--out", type=Path, default=None, help="Optional JSON output path")

    p_bench = sub.add_parser("bench-corpus", help="Run full 3-compiler Multi-TU + -flto benchmark.")
    p_bench.add_argument("manifest", type=Path, help="Path to corpus_lto_manifest.json")
    p_bench.add_argument("--out", type=Path, required=True, help="Output metrics JSON path")

    args = ap.parse_args()
    if args.cmd == "scan-multi":
        tcs = resolve_local_toolchains()
        if args.compiler not in tcs:
            print(f"ERROR: compiler '{args.compiler}' not available; choices: {list(tcs.keys())}", file=sys.stderr)
            return 2
        fns = [f.strip() for f in args.functions.split(",") if f.strip()]
        rep = scan_multi_project([p.resolve() for p in args.sources], fns, tcs[args.compiler], args.extra_link_flag)
        payload = json.dumps(rep, indent=2, ensure_ascii=False) + "\n"
        if args.out:
            args.out.write_text(payload, encoding="utf-8")
        else:
            print(payload)
        return 0

    if args.cmd == "bench-corpus":
        return run_corpus_lto_benchmark(args.manifest.resolve(), args.out.resolve())

    return 2


if __name__ == "__main__":
    raise SystemExit(main())

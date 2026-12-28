#!/usr/bin/env python3
"""Unit and integration tests for erase_audit_v2.py (MTG-046 + MTG-047 Track 2, Probe-H02).

Covers:
  1. MTG-047 Residual Bug #1: x86-64 exact bit-width zero provenance (`xor %al,%al; mov %rax,(%rdi)` REJECTED).
  2. MTG-047 Residual Bug #2: ARM Thumb-2 `.w`/`.n` suffix invalidation (`add.w r0, r0, #1; str r0, [r1]` REJECTED).
  3. MTG-047 Residual Bug #3: `memset` fill-byte == 0 check (`mov $0x41,%esi; call memset` REJECTED).
  4. MTG-047 Residual Bug #4: Nonzero exit + sanitizer + parseable stdout FAILS safe-control accounting,
     AND `secret_bytes=0 nonzero_bytes=32` (non-zero garbage overwrite) triggers `silent_runtime_bypass=True`.
  5. Codex v1 Fix #2 & Fix #4: crash accounting & unrelated non-zero ARM/x86 stores/calls rejected.
  6. End-to-end `erase_audit_v2.py scan-multi` CLI on an unseen ad-hoc 2-file `-flto` C project.
  7. Full `metrics_erase_audit_v2.json` invariants across all 3 compilers x 25 tiers (P=1.0, R=1.0,
     0/150 static ASM safe-control FP, 0/102 host runtime safe-control failures, exact LTO deltas).
"""
from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import erase_audit_v2 as ea2  # noqa: E402


class TestCodexHardenedUnits(unittest.TestCase):
    def test_residual1_x86_bit_width_zero_provenance(self) -> None:
        # 8-bit `xor %al,%al` MUST NOT mark 64-bit `%rax` zero!
        ops_bad64, ev1 = ea2.count_verified_zero_writes(
            ["xor %al,%al", "mov %rax,(%rdi)"], "dummy", {}, "x86_64", "sysv"
        )
        self.assertEqual(ops_bad64, 0, f"xor %al,%al must not authorize 64-bit mov %rax: {ev1}")

        # 16-bit `xor %ax,%ax` MUST NOT mark 32-bit `%eax` zero!
        ops_bad32, ev2 = ea2.count_verified_zero_writes(
            ["xor %ax,%ax", "movl %eax,(%rdi)"], "dummy", {}, "x86_64", "sysv"
        )
        self.assertEqual(ops_bad32, 0, f"xor %ax,%ax must not authorize 32-bit movl %eax: {ev2}")

        # 8-bit `xor %al,%al` DOES authorize 8-bit `movb %al,(%rdi)`
        ops_ok8, _ = ea2.count_verified_zero_writes(
            ["xor %al,%al", "movb %al,(%rdi)"], "dummy", {}, "x86_64", "sysv"
        )
        self.assertEqual(ops_ok8, 1)

        # 32-bit `xor %eax,%eax` DOES zero-extend to full 64-bit `%rax` on x86-64!
        ops_ok64, _ = ea2.count_verified_zero_writes(
            ["xor %eax,%eax", "mov %rax,(%rdi)"], "dummy", {}, "x86_64", "sysv"
        )
        self.assertEqual(ops_ok64, 1)

    def test_residual2_arm_width_suffix_invalidation(self) -> None:
        # `add.w r0, r0, #1` MUST invalidate r0's zero provenance before `str r0, [r1]`!
        ops_addw, ev1 = ea2.count_verified_zero_writes(
            ["movs r0, #0", "add.w r0, r0, #1", "str r0, [r1]"], "dummy", {}, "arm_thumb2", "aapcs"
        )
        self.assertEqual(ops_addw, 0, f"add.w must invalidate r0 zero provenance: {ev1}")

        # `ldr.w r0, [r2]` and `orr.w r0, r0, #4` MUST also invalidate r0!
        ops_ldrw, ev2 = ea2.count_verified_zero_writes(
            ["mov.w r0, #0", "ldr.w r0, [r2]", "strb.w r0, [r1]"], "dummy", {}, "arm_thumb2", "aapcs"
        )
        self.assertEqual(ops_ldrw, 0, f"ldr.w must invalidate r0 zero provenance: {ev2}")

        ops_orrw, ev3 = ea2.count_verified_zero_writes(
            ["movs r0, #0", "orr.w r0, r0, #4", "str r0, [r1]"], "dummy", {}, "arm_thumb2", "aapcs"
        )
        self.assertEqual(ops_orrw, 0, f"orr.w must invalidate r0 zero provenance: {ev3}")

    def test_residual3_memset_nonzero_fill_byte_rejected(self) -> None:
        # SysV x86-64: `mov $0x41,%esi; call memset` (filling with 'A', NOT 0!) MUST be rejected!
        ops_sysv_bad, ev1 = ea2.count_verified_zero_writes(
            ["mov $0x41,%esi", "call 1080 <memset@plt>"], "dummy", {}, "x86_64", "sysv"
        )
        self.assertEqual(ops_sysv_bad, 0, f"Non-zero memset(buf, 0x41, n) must be rejected: {ev1}")

        # Win64 x86-64: `mov $0x41,%edx; call memset` MUST be rejected!
        ops_win_bad, ev2 = ea2.count_verified_zero_writes(
            ["mov $0x41,%edx", "call 140002000 <memset>"], "dummy", {}, "x86_64", "win64"
        )
        self.assertEqual(ops_win_bad, 0, f"Win64 non-zero memset must be rejected: {ev2}")

        # ARM Thumb-2: `movs r1, #65; bl memset` MUST be rejected!
        ops_arm_bad, ev3 = ea2.count_verified_zero_writes(
            ["movs r1, #65", "bl 8100 <memset>"], "dummy", {}, "arm_thumb2", "aapcs"
        )
        self.assertEqual(ops_arm_bad, 0, f"ARM non-zero memset must be rejected: {ev3}")

        # Verified arg2==0 memset IS accepted on SysV, Win64, and ARM!
        self.assertEqual(
            ea2.count_verified_zero_writes(["xor %esi,%esi", "call 1080 <memset@plt>"], "dummy", {}, "x86_64", "sysv")[0],
            1,
        )
        self.assertEqual(
            ea2.count_verified_zero_writes(["mov $0x0,%edx", "call 140002000 <memset>"], "dummy", {}, "x86_64", "win64")[0],
            1,
        )
        self.assertEqual(
            ea2.count_verified_zero_writes(["movs r1, #0", "bl 8100 <memset>"], "dummy", {}, "arm_thumb2", "aapcs")[0],
            1,
        )

    def test_residual4_nonzero_exit_sanitizer_and_nonzero_bytes_oracle(self) -> None:
        # Non-zero exit + sanitizer diagnostic + parseable output MUST fail safe-control accounting!
        rt_san_nz = ea2.parse_runtime_result(
            "S01 secret_bytes=0 nonzero_bytes=0\n",
            "src.c:10: runtime error: signed integer overflow\n",
            "S01",
            "secret_bytes",
            returncode=1,
        )
        self.assertEqual(rt_san_nz["runtime_status"], "SANITIZER_DETECTED")
        self.assertTrue(rt_san_nz["nonzero_exit"])
        self.assertTrue(rt_san_nz["sanitizer_detected"])
        self.assertTrue(ea2.is_safe_control_runtime_failure(rt_san_nz))

        # Garbage overwrite (secret_bytes=0, nonzero_bytes=32) MUST count as silent bypass & fail safe control!
        rt_garbage = ea2.parse_runtime_result(
            "S01 secret_bytes=0 nonzero_bytes=32\n",
            "",
            "S01",
            "secret_bytes",
            returncode=0,
        )
        self.assertEqual(rt_garbage["runtime_status"], "EXECUTED_OK")
        self.assertTrue(rt_garbage["silent_runtime_bypass"])
        self.assertTrue(ea2.is_safe_control_runtime_failure(rt_garbage))

        # Clean zero wipe (secret_bytes=0, nonzero_bytes=0, rc=0, 0 sanitizer) passes!
        rt_clean = ea2.parse_runtime_result(
            "S01 secret_bytes=0 nonzero_bytes=0\n",
            "",
            "S01",
            "secret_bytes",
            returncode=0,
        )
        self.assertFalse(rt_clean["silent_runtime_bypass"])
        self.assertFalse(ea2.is_safe_control_runtime_failure(rt_clean))

    def test_mtg050_1_x86_implicit_mul_div_clobbers_rdx_rax(self) -> None:
        # Single-operand `mul %ecx` implicitly overwrites BOTH %rax AND %rdx!
        # SysV `memset_s` uses %edx (arg3); Win64 `memset` uses %edx (arg2) -> BOTH MUST BE REJECTED!
        ops_mul_sysv, ev1 = ea2.count_verified_zero_writes(
            ["xor %edx,%edx", "mul %ecx", "call 1080 <memset_s@plt>"], "dummy", {}, "x86_64", "sysv"
        )
        self.assertEqual(ops_mul_sysv, 0, f"mul must clobber %edx before memset_s: {ev1}")

        ops_mul_win, ev2 = ea2.count_verified_zero_writes(
            ["xor %edx,%edx", "mul %rcx", "call 140002000 <memset>"], "dummy", {}, "x86_64", "win64"
        )
        self.assertEqual(ops_mul_win, 0, f"mul must clobber %rdx before Win64 memset: {ev2}")

        ops_imul1, ev3 = ea2.count_verified_zero_writes(
            ["xor %edx,%edx", "imul %ecx", "call 1080 <memset_s@plt>"], "dummy", {}, "x86_64", "sysv"
        )
        self.assertEqual(ops_imul1, 0, f"1-operand imul must clobber %edx: {ev3}")

        ops_div, ev4 = ea2.count_verified_zero_writes(
            ["xor %eax,%eax", "xor %edx,%edx", "div %ecx", "mov %rax,(%rdi)"], "dummy", {}, "x86_64", "sysv"
        )
        self.assertEqual(ops_div, 0, f"div must clobber %rax and %rdx: {ev4}")

        ops_idiv, ev5 = ea2.count_verified_zero_writes(
            ["xor %edx,%edx", "idiv %ecx", "call 140002000 <memset>"], "dummy", {}, "x86_64", "win64"
        )
        self.assertEqual(ops_idiv, 0, f"idiv must clobber %edx: {ev5}")

        ops_cdq, ev6 = ea2.count_verified_zero_writes(
            ["xor %edx,%edx", "cdq", "call 1080 <memset_s@plt>"], "dummy", {}, "x86_64", "sysv"
        )
        self.assertEqual(ops_cdq, 0, f"cdq must clobber %edx: {ev6}")

    def test_mtg050_2_case_sensitive_elf_memset_s_rejects_uppercase(self) -> None:
        # Per ELF/C ABI, symbols are case-sensitive: uppercase MEMSET_S / MEMSET / EXPLICIT_BZERO MUST BE REJECTED!
        ops_up1, ev1 = ea2.count_verified_zero_writes(
            ["xor %edx,%edx", "call 1080 <MEMSET_S@plt>"], "dummy", {}, "x86_64", "sysv"
        )
        self.assertEqual(ops_up1, 0, f"Uppercase MEMSET_S must be rejected: {ev1}")

        ops_up2, ev2 = ea2.count_verified_zero_writes(
            ["xor %esi,%esi", "call 1080 <MEMSET@plt>"], "dummy", {}, "x86_64", "sysv"
        )
        self.assertEqual(ops_up2, 0, f"Uppercase MEMSET must be rejected: {ev2}")

        ops_up3, ev3 = ea2.count_verified_zero_writes(
            ["call 1080 <EXPLICIT_BZERO@plt>"], "dummy", {}, "x86_64", "sysv"
        )
        self.assertEqual(ops_up3, 0, f"Uppercase EXPLICIT_BZERO must be rejected: {ev3}")

        # Valid lowercase PLT and GLIBC-versioned symbols STILL pass!
        self.assertEqual(
            ea2.count_verified_zero_writes(["xor %edx,%edx", "call 1080 <memset_s@@GLIBC_2.38>"], "dummy", {}, "x86_64", "sysv")[0],
            1,
        )
        self.assertEqual(
            ea2.count_verified_zero_writes(["xor %edx,%edx", "call 1080 <memset_s@plt>"], "dummy", {}, "x86_64", "sysv")[0],
            1,
        )

    def test_mtg051_1_x86_paren_aware_1op_imul_memory_clobbers_rdx(self) -> None:
        # 1-operand memory form `imull (%rbx,%rcx,4)` has commas inside parens -> MUST be recognized as 1-op and clobber %edx/%rax!
        ops_m1, ev1 = ea2.count_verified_zero_writes(
            ["xor %edx,%edx", "imull (%rbx,%rcx,4)", "call 1080 <memset_s@plt>"], "dummy", {}, "x86_64", "sysv"
        )
        self.assertEqual(ops_m1, 0, f"1-op imull (%rbx,%rcx,4) must clobber %edx: {ev1}")

        ops_m2, ev2 = ea2.count_verified_zero_writes(
            ["xor %eax,%eax", "xor %edx,%edx", "imulq 0x10(%rbx,%rcx,8)", "mov %rax,(%rdi)"], "dummy", {}, "x86_64", "sysv"
        )
        self.assertEqual(ops_m2, 0, f"1-op imulq 0x10(%rbx,%rcx,8) must clobber %rax: {ev2}")

        # 2-operand and 3-operand `imul` with memory addressing MUST NOT clobber unrelated %edx!
        ops_2op, _ = ea2.count_verified_zero_writes(
            ["xor %edx,%edx", "imull (%rbx,%rcx,4), %r8d", "call 1080 <memset_s@plt>"], "dummy", {}, "x86_64", "sysv"
        )
        self.assertEqual(ops_2op, 1)

        ops_3op, _ = ea2.count_verified_zero_writes(
            ["xor %edx,%edx", "imull $0x5, (%rbx,%rcx,4), %r8d", "call 1080 <memset_s@plt>"], "dummy", {}, "x86_64", "sysv"
        )
        self.assertEqual(ops_3op, 1)

    def test_mtg051_2_x86_8bit_mulb_divb_preserves_edx_clobbers_ax(self) -> None:
        # Byte-width `mulb`/`imulb`/`divb`/`idivb` (and unsuffixed 8-bit reg `mul %cl`) writes ONLY %ax and PRESERVES %edx!
        for insn in ("mulb %cl", "mul %cl", "imulb %cl", "imulb (%rbx,%rcx,4)", "divb %cl", "idivb %cl"):
            ops_keep, ev = ea2.count_verified_zero_writes(
                ["xor %edx,%edx", insn, "call 1080 <memset_s@plt>"], "dummy", {}, "x86_64", "sysv"
            )
            self.assertEqual(ops_keep, 1, f"8-bit `{insn}` must preserve %edx: {ev}")

        # Byte-width `mulb %cl` MUST still clobber %ax/%rax!
        ops_ax, ev_ax = ea2.count_verified_zero_writes(
            ["xor %eax,%eax", "mulb %cl", "mov %rax,(%rdi)"], "dummy", {}, "x86_64", "sysv"
        )
        self.assertEqual(ops_ax, 0, f"8-bit mulb must clobber %rax: {ev_ax}")

        # 16-bit `mulw %cx` MUST clobber %edx!
        ops_w, ev_w = ea2.count_verified_zero_writes(
            ["xor %edx,%edx", "mulw %cx", "call 1080 <memset_s@plt>"], "dummy", {}, "x86_64", "sysv"
        )
        self.assertEqual(ops_w, 0, f"16-bit mulw must clobber %edx: {ev_w}")

    def test_mtg051_3_elf_strict_symbol_identity_rejects_leading_underscore(self) -> None:
        # On ELF (`sysv`, `aapcs`), user symbols `_memset_s`, `_memset`, `_explicit_bzero`, `_bzero`, `__memset_s` MUST BE REJECTED!
        for bad_sym in ("_memset_s@plt", "_memset_s", "__memset_s@plt", "_memset@plt", "_explicit_bzero@plt", "_bzero@plt"):
            ops_elf, ev = ea2.count_verified_zero_writes(
                ["xor %esi,%esi", "xor %edx,%edx", f"call 1080 <{bad_sym}>"], "dummy", {}, "x86_64", "sysv"
            )
            self.assertEqual(ops_elf, 0, f"ELF SysV must reject leading-underscore `{bad_sym}`: {ev}")

        ops_arm_bad, ev_arm = ea2.count_verified_zero_writes(
            ["movs r1, #0", "movs r2, #0", "bl 8100 <_memset_s>"], "dummy", {}, "arm_thumb2", "aapcs"
        )
        self.assertEqual(ops_arm_bad, 0, f"ARM ELF must reject `_memset_s`: {ev_arm}")

        # Fortified glibc ELF symbols `__memset_chk` and `__explicit_bzero_chk` STILL match explicitly!
        self.assertEqual(
            ea2.count_verified_zero_writes(["xor %esi,%esi", "call 1080 <__memset_chk@plt>"], "dummy", {}, "x86_64", "sysv")[0],
            1,
        )
        self.assertEqual(
            ea2.count_verified_zero_writes(["call 1080 <__explicit_bzero_chk@plt>"], "dummy", {}, "x86_64", "sysv")[0],
            1,
        )

        # COFF/PE (`win64`) / Mach-O (`macho`) allows at most ONE single leading `_`, while still rejecting `__memset_s`!
        self.assertEqual(
            ea2.count_verified_zero_writes(["xor %r8d,%r8d", "call 140002000 <_memset_s>"], "dummy", {}, "x86_64", "win64")[0],
            1,
        )
        self.assertEqual(
            ea2.count_verified_zero_writes(["xor %r8d,%r8d", "call 140002000 <__memset_s>"], "dummy", {}, "x86_64", "win64")[0],
            0,
        )

    def test_mtg049_1_arm_pop_range_r0_r4_invalidates_r1(self) -> None:
        # `pop.w {r0-r4, pc}` MUST expand `[r0..r4]` and invalidate interior register `r1`!
        ops_bad, ev = ea2.count_verified_zero_writes(
            ["movs r1, #0", "pop.w {r0-r4, pc}", "blx r5"], "dummy", {}, "arm_thumb2", "aapcs"
        )
        self.assertEqual(ops_bad, 0, f"pop.w {{r0-r4}} must invalidate interior r1: {ev}")

        ops_bad2, ev2 = ea2.count_verified_zero_writes(
            ["movs r2, #0", "ldmia.w r6!, {r0-r3}", "str r2, [r5]"], "dummy", {}, "arm_thumb2", "aapcs"
        )
        self.assertEqual(ops_bad2, 0, f"ldmia.w {{r0-r3}} must invalidate interior r2: {ev2}")

    def test_mtg049_2_exact_memset_s_symbol_boundary(self) -> None:
        # `call memset_something` MUST NOT receive C11 `memset_s` or `memset` credit!
        ops_bad1, ev1 = ea2.count_verified_zero_writes(
            ["xor %edx,%edx", "xor %esi,%esi", "call 1080 <memset_something@plt>"], "dummy", {}, "x86_64", "sysv"
        )
        self.assertEqual(ops_bad1, 0, f"memset_something must not match memset_s/memset: {ev1}")

        ops_bad2, ev2 = ea2.count_verified_zero_writes(
            ["xor %edx,%edx", "call 1080 <my_memset_s_wrapper>"], "dummy", {}, "x86_64", "sysv"
        )
        self.assertEqual(ops_bad2, 0, f"my_memset_s_wrapper must not match exact memset_s: {ev2}")

    def test_mtg049_3_full_width_arg2_rejects_sil_only(self) -> None:
        # `%esi = 0x100; xor %sil,%sil` leaves `%esi == 0x100` (non-zero 32-bit int!) -> MUST BE REJECTED!
        ops_bad_ind, ev1 = ea2.count_verified_zero_writes(
            ["mov $0x100,%esi", "xor %sil,%sil", "call *%rax"], "dummy", {}, "x86_64", "sysv"
        )
        self.assertEqual(ops_bad_ind, 0, f"8-bit xor %sil,%sil must not pass full-width arg2 check: {ev1}")

        ops_bad_ms, ev2 = ea2.count_verified_zero_writes(
            ["mov $0x100,%esi", "xor %sil,%sil", "call 1080 <memset@plt>"], "dummy", {}, "x86_64", "sysv"
        )
        self.assertEqual(ops_bad_ms, 0, f"8-bit xor %sil,%sil must not pass memset arg2 check: {ev2}")

        # Full 32-bit `xor %esi,%esi` zero-extends to 64-bit -> ACCEPTED!
        ops_ok, _ = ea2.count_verified_zero_writes(
            ["mov $0x100,%esi", "xor %esi,%esi", "call *%rax"], "dummy", {}, "x86_64", "sysv"
        )
        self.assertEqual(ops_ok, 1)

    def test_mtg048_1_unsuffixed_rep_stos_operand_width(self) -> None:
        # 8-bit `xor %al,%al` MUST NOT authorize 64-bit unsuffixed `rep stos %rax,%es:(%rdi)`!
        ops_bad, ev1 = ea2.count_verified_zero_writes(
            ["xor %al,%al", "rep stos %rax,%es:(%rdi)"], "dummy", {}, "x86_64", "sysv"
        )
        self.assertEqual(ops_bad, 0, f"8-bit %al must not authorize 64-bit rep stos %rax: {ev1}")

        # 32-bit `xor %eax,%eax` zero-extends to 64-bit -> DOES authorize `rep stos %rax,%es:(%rdi)`!
        ops_ok, _ = ea2.count_verified_zero_writes(
            ["xor %eax,%eax", "rep stos %rax,%es:(%rdi)"], "dummy", {}, "x86_64", "sysv"
        )
        self.assertEqual(ops_ok, 1)

        # 8-bit `xor %al,%al` DOES authorize `rep stos %al,%es:(%rdi)`
        ops_ok8, _ = ea2.count_verified_zero_writes(
            ["xor %al,%al", "rep stos %al,%es:(%rdi)"], "dummy", {}, "x86_64", "sysv"
        )
        self.assertEqual(ops_ok8, 1)

    def test_mtg048_2_arm_pop_w_invalidates_zero(self) -> None:
        # `pop.w {r1, pc}` and `ldmia.w r0!, {r1, r2}` MUST invalidate r1!
        ops_popw, ev1 = ea2.count_verified_zero_writes(
            ["movs r1, #0", "pop.w {r1, r4}", "blx r3"], "dummy", {}, "arm_thumb2", "aapcs"
        )
        self.assertEqual(ops_popw, 0, f"pop.w must invalidate r1: {ev1}")

        ops_ldmw, ev2 = ea2.count_verified_zero_writes(
            ["movs r1, #0", "ldmia.w r0!, {r1, r2}", "str r1, [r3]"], "dummy", {}, "arm_thumb2", "aapcs"
        )
        self.assertEqual(ops_ldmw, 0, f"ldmia.w must invalidate r1: {ev2}")

    def test_mtg048_3_xchg_and_memset_s_arg3(self) -> None:
        # `xchg %rsi,%rax` MUST invalidate BOTH %rsi AND %rax so `call memset` is REJECTED!
        ops_xchg, ev1 = ea2.count_verified_zero_writes(
            ["xor %esi,%esi", "xchg %rsi,%rax", "call 1080 <memset@plt>"], "dummy", {}, "x86_64", "sysv"
        )
        self.assertEqual(ops_xchg, 0, f"xchg must invalidate %rsi: {ev1}")

        # `memset_s(dest, destsz, ch, count)` uses arg3 (%edx SysV / %r8d Win64 / r2 ARM), NOT arg2!
        # Setting arg2 (%esi)=0 while arg3 (%edx)=0x41 MUST BE REJECTED!
        ops_ms_bad_sysv, ev2 = ea2.count_verified_zero_writes(
            ["xor %esi,%esi", "mov $0x41,%edx", "call 1080 <memset_s@plt>"], "dummy", {}, "x86_64", "sysv"
        )
        self.assertEqual(ops_ms_bad_sysv, 0, f"memset_s with non-zero arg3 (%edx) must be rejected: {ev2}")

        ops_ms_bad_win, ev3 = ea2.count_verified_zero_writes(
            ["xor %edx,%edx", "mov $0x41,%r8d", "call 140002000 <memset_s>"], "dummy", {}, "x86_64", "win64"
        )
        self.assertEqual(ops_ms_bad_win, 0, f"Win64 memset_s with non-zero arg3 (%r8d) must be rejected: {ev3}")

        ops_ms_bad_arm, ev4 = ea2.count_verified_zero_writes(
            ["movs r1, #0", "movs r2, #65", "bl 8100 <memset_s>"], "dummy", {}, "arm_thumb2", "aapcs"
        )
        self.assertEqual(ops_ms_bad_arm, 0, f"ARM memset_s with non-zero arg3 (r2) must be rejected: {ev4}")

        # Verified arg3==0 memset_s IS accepted on SysV, Win64, and ARM!
        self.assertEqual(
            ea2.count_verified_zero_writes(["xor %edx,%edx", "call 1080 <memset_s@plt>"], "dummy", {}, "x86_64", "sysv")[0],
            1,
        )
        self.assertEqual(
            ea2.count_verified_zero_writes(["xor %r8d,%r8d", "call 140002000 <memset_s>"], "dummy", {}, "x86_64", "win64")[0],
            1,
        )
        self.assertEqual(
            ea2.count_verified_zero_writes(["movs r2, #0", "bl 8100 <memset_s>"], "dummy", {}, "arm_thumb2", "aapcs")[0],
            1,
        )

    def test_mtg048_4_stdout_ubsan_detected(self) -> None:
        # Recoverable UBSan diagnostic printed to STDOUT with returncode=0 MUST trigger SANITIZER_DETECTED!
        rt = ea2.parse_runtime_result(
            "src.c:42:9: runtime error: signed integer overflow\nS03 ret=-1\n",
            "",
            "S03",
            "expect_neg1",
            returncode=0,
        )
        self.assertEqual(rt["runtime_status"], "SANITIZER_DETECTED")
        self.assertTrue(rt["sanitizer_detected"])
        self.assertTrue(ea2.is_safe_control_runtime_failure(rt))

    def test_fix4_rejects_unrelated_nonzero_arm_strb_and_indirect_call(self) -> None:
        insns = ["movs r3, #65", "strb.w r3, [r0], #1", "movs r1, #7", "blx r4"]
        ops, ev = ea2.count_verified_zero_writes(insns, "dummy", {}, "arm_thumb2", "aapcs")
        self.assertEqual(ops, 0, f"Non-zero store/call must not count as wipe: {ev}")

        insns_ok = ["movs r2, #0", "strb.w r2, [r3], #1", "movs r1, #0", "blx r4"]
        ops_ok, _ = ea2.count_verified_zero_writes(insns_ok, "dummy", {}, "arm_thumb2", "aapcs")
        self.assertEqual(ops_ok, 2)

    def test_fix4_rejects_unrelated_nonzero_x86_store_and_indirect_call(self) -> None:
        insns = ["mov $0x41,%edx", "movb %dl,(%rax)", "mov $0x1,%esi", "call *%r9"]
        ops, ev = ea2.count_verified_zero_writes(insns, "dummy", {}, "x86_64", "sysv")
        self.assertEqual(ops, 0, f"Non-zero x86 store/call must not count as wipe: {ev}")

        insns_ok = ["xor %edx,%edx", "movb %dl,(%rax)", "xor %esi,%esi", "call *%r9"]
        ops_ok, _ = ea2.count_verified_zero_writes(insns_ok, "dummy", {}, "x86_64", "sysv")
        self.assertEqual(ops_ok, 2)

    def test_fix2_crash_never_silently_dropped(self) -> None:
        rt = ea2.parse_runtime_result("", "", "X01", "expect_neg1", returncode=-11)
        self.assertEqual(rt["runtime_status"], "RUNTIME_CRASH")
        self.assertIsNone(rt["silent_runtime_bypass"])
        self.assertTrue(ea2.is_safe_control_runtime_failure(rt))
        pr = ea2.compute_precision_recall(
            [{"id": "X01"}],
            {"X01": {"runtime": rt, "verdict": {"erasure_alert": False}}},
        )
        self.assertEqual(pr["runtime_crash_count"], 1)
        self.assertEqual(pr["runtime_crash_ids"], ["X01"])
        self.assertEqual(pr["evaluated_runtime_functions"], 0)


class TestUnseenTwoFileLtoCli(unittest.TestCase):
    def test_scan_multi_cli_on_unseen_two_file_lto_project(self) -> None:
        helper_c = """
#include <limits.h>
int unseen_helper_sum(int a, int b) { return a + b; }
int unseen_helper_safe(int a, int b) {
    if (a < 0 || b < 0) return -2;
    return (a > INT_MAX - b) ? -1 : 0;
}
"""
        entry_c = """
extern int unseen_helper_sum(int a, int b);
extern int unseen_helper_safe(int a, int b);

__attribute__((noinline, noclone, used))
int unseen_lto_vuln_guard(int a, int b) {
    if (a < 0 || b < 0) return -2;
    int s = unseen_helper_sum(a, b);
    if (s < a) return -1;
    return 0;
}

__attribute__((noinline, noclone, used))
int unseen_lto_safe_guard(int a, int b) {
    return unseen_helper_safe(a, b);
}

static volatile int va = 0x70000000, vb = 0x20000000;
int main(void) {
    return unseen_lto_vuln_guard(va, vb) + unseen_lto_safe_guard(va, vb);
}
"""
        with tempfile.TemporaryDirectory(prefix="test_lto_unseen_") as td:
            p = Path(td)
            f1, f2, out_json = p / "u_helper.c", p / "u_entry.c", p / "scan_v2.json"
            f1.write_text(helper_c, encoding="utf-8")
            f2.write_text(entry_c, encoding="utf-8")
            compiler_id = "linux_x86_64_gcc" if sys.platform.startswith("linux") else "win_x86_64_gcc16"
            cmd = [
                sys.executable, "-B", str(ROOT / "erase_audit_v2.py"),
                "scan-multi", str(f1), str(f2),
                "--functions", "unseen_lto_vuln_guard,unseen_lto_safe_guard",
                "--compiler", compiler_id,
                "--out", str(out_json),
            ]
            r = subprocess.run(cmd, capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, msg=r.stderr)
            rep = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertEqual(rep["status"], "DRAFT")
            self.assertEqual(rep["tiers"]["O2"]["alert_functions"], [])
            self.assertEqual(rep["tiers"]["O2_flto"]["alert_functions"], ["unseen_lto_vuln_guard"])
            self.assertEqual(rep["tiers"]["O2_flto"]["lto_induced_functions"], ["unseen_lto_vuln_guard"])
            self.assertEqual(rep["tiers"]["O2_flto_mitigated"]["alert_functions"], [])


class TestCorpusLtoMeasuredMetrics(unittest.TestCase):
    def test_metrics_v2_invariants_and_deltas(self) -> None:
        mp = ROOT / "metrics_erase_audit_v2.json"
        self.assertTrue(mp.is_file(), "metrics_erase_audit_v2.json missing")
        d = json.loads(mp.read_text(encoding="utf-8"))
        self.assertEqual(d["status"], "DRAFT")
        self.assertIsNone(d["independent_auditor"])

        gd = d["global_audit_denominators"]
        self.assertEqual(gd["static_asm_safe_control_checks"], 150)
        self.assertEqual(gd["static_asm_safe_control_fp"], 0)
        self.assertEqual(gd["host_runtime_safe_control_checks"], 102)
        self.assertEqual(gd["host_runtime_safe_control_failures"], 0)
        self.assertEqual(gd["host_runtime_crashes_or_parse_errors"], 0)

        deltas = d["lto_delta_summary"]
        self.assertEqual(deltas["wsl_linux_x86_64_gcc13"]["delta_O2_to_O2_flto_asm"], 9)
        self.assertEqual(deltas["wsl_linux_x86_64_gcc13"]["delta_O2_to_O2_flto_runtime"], 8)
        self.assertEqual(deltas["win_x86_64_gcc16"]["delta_O2_to_O2_flto_asm"], 7)
        self.assertEqual(deltas["win_x86_64_gcc16"]["delta_O2_to_O2_flto_runtime"], 6)
        self.assertEqual(deltas["embedded_arm_cortex_m4_gcc15"]["delta_O2_to_O2_flto_asm"], 7)

        # Verify S01 & S02 have BOTH secret_bytes_remaining==0 AND nonzero_bytes_remaining==0 on all host tiers
        for tc_id in ("wsl_linux_x86_64_gcc13", "win_x86_64_gcc16"):
            for tname, tdata in d["toolchains"][tc_id]["tiers"].items():
                for sid in ("S01", "S02"):
                    rt = tdata["cases"][sid]["runtime"]
                    self.assertEqual(rt["secret_bytes_remaining"], 0, f"{tc_id}:{tname}:{sid}")
                    self.assertEqual(rt["nonzero_bytes_remaining"], 0, f"{tc_id}:{tname}:{sid}")
                if tname == "O0":
                    continue
                pr = d["summary_matrix"][tc_id][tname]["scanner_vs_runtime"]
                self.assertEqual(pr["precision"], 1.0, f"{tc_id}:{tname} precision != 1.0")
                self.assertEqual(pr["recall"], 1.0, f"{tc_id}:{tname} recall != 1.0")
                self.assertEqual(pr["runtime_crash_count"], 0)
                self.assertEqual(pr["parse_error_count"], 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)

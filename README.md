# erase-audit

**Zero-dependency deterministic disassembly auditor for silent security-check & key-zeroization erasure under C `-O2` and `-flto` link-time optimization.**

When C projects are split across multiple `.c` files, many security checks (signed-overflow guards, null-pointer checks after `memcpy`/`memcmp`, or secret-key `memset` zeroization) appear to survive `-O2` compilation because cross-TU calls hide undefined behavior or dead-store opportunities. Once `-flto` (Link-Time Optimization) is enabled, cross-file inlining silently deletes those security checks from the final linked binary — often with **zero compiler warnings** and even **zero ASan/UBSan alerts** (for dead-store key-wipe erasure).

`erase-audit` compiles multi-file C projects across optimization tiers (`-O0`, `-O2`, `-O2 -flto`, `-Os -flto`, and hardened `-O2 -flto -fwrapv -fno-delete-null-pointer-checks`), disassembles the **final linked ELF64 / PE-COFF / ARM Thumb-2 binary** via `objdump -d`, and tracks bit-width-exact register zero-value data-flow provenance across `x86_64` (SysV & Win64) and `ARM Thumb-2` (AAPCS).

---

## Key Empirical Highlights (Multi-TU 7-Module × 18-Function Corpus)

Measured across 3 real GCC toolchains (`x86_64` Linux ELF64 GCC 13.3, `x86_64` Windows MinGW PE/COFF GCC 16.2, and `ARM Cortex-M4` Thumb-2 ELF GCC 15.3) with a zero-UB `-Wl,--wrap=free` live-heap probe:

| Toolchain / Binary Format | Separate `-O2` (ASM / Runtime Bypass) | Whole-Program `-O2 -flto` & `-Os -flto` | Net `-flto` Delta (`Δ`) | Hardened `-fwrapv -fno-delete-null-pointer-checks` | Safe-Control False Positives |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Linux x86_64 GCC 13.3** (`ELF64`) | `3/12` ASM · `3` bypasses | **`12/12` ASM · `11` bypasses** | **`+9` ASM / `+8` live bypasses** | `3/12` *(only heap DSE `M01–M03` remain)* | **`0/6`** across all tiers |
| **Windows x86_64 GCC 16.2** (`PE/COFF`) | `3/12` ASM · `3` bypasses | **`10/12` ASM · `9` bypasses** | **`+7` ASM / `+6` live bypasses** | `3/12` | **`0/6`** across all tiers |
| **ARM Cortex-M4 GCC 15.3** (`Thumb-2 ELF`) | `3/12` ASM *(cross-target)* | **`10/12` ASM** | **`+7` ASM** | `3/12` | **`0/6`** across all tiers |

- **Scanner Precision / Recall vs. live runtime oracle**: **`1.0000 / 1.0000`** across all 15 host optimization tiers (`0/150` static ASM safe-control FP, `0/102` host runtime safe-control failures, `0` silent crash drops).
- **ASan/UBSan blind spot**: Local heap key zeroization (`M03`) is already dead-store eliminated under `-O1 -fsanitize=address,undefined`, leaking `32/32` secret bytes with **0** ASan/UBSan warnings.
- **Exact ABI / ISA edge-case hardening (21 unit & live-LTO tests)**:
  - Exact x86-64 register bit-width zero provenance (`xor %al,%al` does not authorize 64-bit `mov %rax,(%rdi)`, whereas `xor %eax,%eax` zero-extends to 64 bits).
  - Parenthesis-aware x86 operand splitting + implicit `mul`/`div`/`imul` `%rax`/`%rdx` clobber tracking (distinguishing 8-bit `mulb` from 16/32/64-bit forms).
  - ARM Thumb-2 `.w`/`.n` suffix invalidation and hyphenated register-list ranges (`pop.w {r0-r4}`).
  - Strict case-sensitive ABI symbol matching (`memset` checks `arg2 == 0`; C11 `memset_s` checks `arg3 == 0`; ELF forbids arbitrary leading-`_` stripping while explicitly recognizing `__memset_chk` / `__explicit_bzero_chk`).

---

## Quickstart (Under 2 Minutes — Pure Python 3 Stdlib + GCC/Binutils)

```bash
# 1. Run all 21 unit + live 2-file -flto CLI integration tests
python3 -B -m unittest discover -s tests -v

# 2. Scan any multi-file C project for -O2 vs -O2 -flto security-check erasure
python3 -B erase_audit_v2.py scan-multi file1.c file2.c --functions fn_a,fn_b --out scan_report.json
```

## Explicit Scope & Known Limitations

- **Stripped binaries**: Symbol-based `objdump -d` attribution requires intact function symbols (or DWARF/export boundaries) and does not recover fully stripped + inlined entry points.
- **LTO specialization clones**: Constant-propagated clones (`<fn>.constprop.N` / `.isra.N`) in arbitrary callers may require scanning clone symbols alongside the primary symbol.
- **Toolchains measured**: Verified empirically on the 3 GCC toolchains above; Clang ThinLTO/FullLTO and MSVC `/GL /LTCG` are not yet benchmarked.
- **Cross-target ARM**: ARM Cortex-M4 binaries are audited statically via linked Thumb-2 disassembly (`NOT_EXECUTED_CROSS_TARGET`) rather than executed on hardware.

## License

MIT License — see [LICENSE](LICENSE).

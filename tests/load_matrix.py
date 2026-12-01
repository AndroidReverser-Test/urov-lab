#!/usr/bin/env python3
"""Generate real assembler fixtures; no hand-coded opcode oracle/dependencies."""
from pathlib import Path
import sys


def generate(out):
    out.mkdir(parents=True, exist_ok=True)
    cases = []

    def add(insn, offset=32):
        cases.append((insn, offset))

    scalar = [
        ("b", "w", 1), ("h", "w", 2), ("", "w", 4), ("", "x", 8),
        ("sb", "w", 1), ("sb", "x", 1), ("sh", "w", 2),
        ("sh", "x", 2), ("sw", "x", 4),
    ]
    for suffix, reg, size in scalar:
        name, dst = "ldr" + suffix, reg + "2"
        for imm in (0, 3 * size):
            add(f"{name} {dst}, [x0, #{imm}]")
        for imm in (-256, -1, 0, 255):
            add(f"ldur{suffix} {dst}, [x0, #{imm}]")
            add(f"ldtr{suffix} {dst}, [x0, #{imm}]")
        for imm in (-16, 16):
            add(f"{name} {dst}, [x0, #{imm}]!")
            add(f"{name} {dst}, [x0], #{imm}")
        for ext, rm in (("uxtw", "w1"), ("sxtw", "w1"), ("lsl", "x1"), ("sxtx", "x1")):
            for shift in sorted({0, size.bit_length() - 1}):
                add(f"{name} {dst}, [x0, {rm}, {ext} #{shift}]")
                if ext != "uxtw":
                    add(f"{name} {dst}, [x0, {rm}, {ext} #{shift}]", -4)
        add(f"{name} {reg}zr, [x0]")
        for imm in (-16, 0, 16):
            add(f"ldapur{suffix} {dst}, [x0, #{imm}]")
    add("ldr x0, [x0]")
    for size, reg in ((1, "b"), (2, "h"), (4, ""), (8, "")):
        dst = "x2" if size == 8 else "w2"
        for prefix in ("ldar", "ldlar", "ldapr", "ldxr", "ldaxr"):
            add(f"{prefix}{reg} {dst}, [x0]")
    for reg, size in (("w", 4), ("x", 8)):
        for name in ("ldp", "ldnp", "ldpsw"):
            if name == "ldpsw" and reg != "x":
                continue
            width = 4 if name == "ldpsw" else size
            for imm in (-2 * width, 0, 2 * width):
                add(f"{name} {reg}2, {reg}3, [x0, #{imm}]")
                if name != "ldnp":
                    add(f"{name} {reg}2, {reg}3, [x0, #{imm}]!")
                    add(f"{name} {reg}2, {reg}3, [x0], #{imm}")
        for name in ("ldxp", "ldaxp"):
            add(f"{name} {reg}2, {reg}3, [x0]")
    for reg, size in (("b", 1), ("h", 2), ("s", 4), ("d", 8), ("q", 16)):
        for imm in (0, 3 * size):
            add(f"ldr {reg}2, [x0, #{imm}]")
        for imm in (-256, -1, 0, 255):
            add(f"ldur {reg}2, [x0, #{imm}]")
        for imm in (-16, 16):
            add(f"ldr {reg}2, [x0, #{imm}]!")
            add(f"ldr {reg}2, [x0], #{imm}")
        for ext, rm in (("uxtw", "w1"), ("sxtw", "w1"), ("lsl", "x1"), ("sxtx", "x1")):
            for shift in sorted({0, size.bit_length() - 1}):
                add(f"ldr {reg}2, [x0, {rm}, {ext} #{shift}]")
                if ext != "uxtw":
                    add(f"ldr {reg}2, [x0, {rm}, {ext} #{shift}]", -4)
        if size >= 4:
            for name in ("ldp", "ldnp"):
                for imm in (-2 * size, 0, 2 * size):
                    add(f"{name} {reg}2, {reg}3, [x0, #{imm}]")
                    if name == "ldp":
                        add(f"{name} {reg}2, {reg}3, [x0, #{imm}]!")
                        add(f"{name} {reg}2, {reg}3, [x0], #{imm}")

    # Optional CPU features are assembled, then probed by the native runner.
    for reg, size in (("w", 4), ("x", 8)):
        add(f"ldapr {reg}2, [x0], #{size}")
        for first, second in ((reg + "2", reg + "3"), (reg + "zr", reg + "3")):
            add(f"ldiapp {first}, {second}, [x0]")
            add(f"ldiapp {first}, {second}, [x0], #{size * 2}")
    for reg, width in (("b", 1), ("h", 2), ("s", 4), ("d", 8), ("q", 16)):
        # Keep native positive cases aligned even when SCTLR.nAA is disabled.
        for imm in (-256, -width, 0, width, (255 // width) * width):
            add(f"ldapur {reg}2, [x0, #{imm}]")
    for reg in (0, 31):
        for lane in (0, 1):
            add(f"ldap1 {{v{reg}.d}}[{lane}], [x0]")

    def structure(name, regs, total):
        add(f"{name} {regs}, [x0]")
        add(f"{name} {regs}, [x0], #{total}")
        add(f"{name} {regs}, [x0], x1")
        add(f"{name} {regs}, [x0], x1", -32)

    for count in range(1, 5):
        for first in (0, 31):
            for size, letter in ((1, "b"), (2, "h"), (4, "s"), (8, "d")):
                for lane in range(16 // size):
                    regs = ", ".join(f"v{(first+i)%32}.{letter}" for i in range(count))
                    structure(f"ld{count}", "{" + regs + f"}}[{lane}]", size * count)
                for width in (8, 16):
                    regs = ", ".join(f"v{(first+i)%32}.{width//size}{letter}" for i in range(count))
                    structure(f"ld{count}r", "{" + regs + "}", size * count)
                    structure("ld1", "{" + regs + "}", width * count)
                    if count > 1 and not (width == 8 and size == 8):
                        structure(f"ld{count}", "{" + regs + "}", width * count)
    # A writeback result is allowed to be outside the user VA range or wrap.
    add("ld1 {v0.16b}, [x0], x1", 1 << 60)
    add("ld1 {v0.16b}, [x0], x1", -(1 << 60))
    # Run every applicable family with SP too, including SP writeback. The
    # native runner switches stacks without storing on the RX source page.
    cases.extend((insn.replace("[x0", "[sp"), offset) for insn, offset in list(cases))
    assembly = ["/* Generated by load_matrix.py. */", ".text", ".arch armv8.9-a+rcpc3"]
    header = ["/* Generated by load_matrix.py. */", "struct load_case { const char *name; void (*fn)(void); int64_t offset; };"]
    for i, (insn, _) in enumerate(cases):
        name = f"uro_load_case_{i}"
        assembly.extend([".balign 4", f".global {name}", f".type {name}, %function", f"{name}:", insn, "ret", f".size {name}, .-{name}"])
        header.append(f"extern void {name}(void);")
    header.append("static const struct load_case load_cases[] = {")
    for i, (insn, offset) in enumerate(cases):
        header.append(f'{{"{insn}", uro_load_case_{i}, {offset}LL}},')
    header.append("};")
    literals = (("ldr", "w2"), ("ldr", "x2"), ("ldrsw", "x2"),
                ("ldr", "s2"), ("ldr", "d2"), ("ldr", "q2"))
    for i, (name, reg) in enumerate(literals):
        symbol = f"uro_literal_{i}"
        assembly.extend([".balign 4", f".global {symbol}", f"{symbol}:",
                         f"{name} {reg}, .+4096", "ret"])
        header.append(f"extern void {symbol}(void);")
    header.append("static const struct load_case literal_cases[] = {")
    for i, (name, reg) in enumerate(literals):
        header.append(f'{{"{name} {reg}, literal", uro_literal_{i}, 0}},')
    header.append("};")
    (out / "load_matrix.S").write_text("\n".join(assembly) + "\n")
    (out / "load_matrix.h").write_text("\n".join(header) + "\n")
    print(f"Generated {len(cases)} assembler load cases")


if __name__ == "__main__":
    generate(Path(sys.argv[1]))

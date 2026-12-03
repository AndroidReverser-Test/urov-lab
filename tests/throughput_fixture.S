/* SPDX-License-Identifier: GPL-2.0-or-later */
.text
.p2align 4
.global throughput_read
.type throughput_read,%function
throughput_read:
    clrex
    ldr x0, [x0]
    ret
.size throughput_read, .-throughput_read
.section .note.GNU-stack,"",%progbits

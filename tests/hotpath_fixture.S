/* SPDX-License-Identifier: GPL-2.0-or-later */
.text
.p2align 4
.global hotpath_short
.type hotpath_short,%function
hotpath_short:
    clrex
    ldr x0, [x0]
    ret
.size hotpath_short, .-hotpath_short

/* A long negative LL/SC proof without executing the padding. The branch map
 * must still see the real code, and memo hits must revalidate every word. */
.p2align 4
.global hotpath_long
.type hotpath_long,%function
hotpath_long:
    clrex
    b 1f
    .rept 1024
    nop
    .endr
1:  ldr x0, [x0]
    ret
.size hotpath_long, .-hotpath_long
.section .note.GNU-stack,"",%progbits

.section .text.head,"ax"
.global _start
.balign 64
_start:
    msr daifset, #0xf
    mrs x11, sctlr_el1
    tbz w11, #0, 8f
    /* MMU is ON: compute PA of label 1 (VA - L) and branch there after MMU off */
    adr x9, 1f
    ldr x10, =0xffffffef86fc4000
    sub x9, x9, x10
    bic x11, x11, #0x1
    bic x11, x11, #0x4
    bic x11, x11, #0x800
    msr sctlr_el1, x11
    isb
    br x9
8:
    b 1f
1:
    ldr x9, =0x85f00000
    mov sp, x9
    dsb sy
    isb
    mrs x0, CurrentEL
    cmp x0, #8
    b.eq 9f
    adrp x1, vectors
    add  x1, x1, :lo12:vectors
    msr vbar_el1, x1
    b    2f
9:
    adrp x1, vectors
    add  x1, x1, :lo12:vectors
    msr vbar_el2, x1
2:
    ldr x20, =__bss_start
    ldr x21, =__bss_end
3:  cmp x20, x21
    b.hs 4f
    str xzr, [x20], #8
    b   3b
4:  bl main
5:  wfi
    b   5b

.balign 2048
vectors:
    .rept 16
    b sync_fault
    .balign 128
    .endr

.balign 4
.global sync_fault
sync_fault:
    ldr x0, =0x86006000
    mrs x1, esr_el1
    str x1, [x0]
    mrs x1, far_el1
    str x1, [x0, #8]
    mrs x1, elr_el1
    str x1, [x0, #16]
    ldr x0, =0x9d400000
    ldr w3, =0xffff0000
    mov x6, #2000
2:  str w3, [x0], #4
    subs x6, x6, #1
    b.ne 2b
3:  wfi
    b   3b

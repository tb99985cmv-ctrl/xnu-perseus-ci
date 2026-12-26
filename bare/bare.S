.section .text.head,"ax"
.global _start
.align 6
_start:
    b   _start_real
    .word 0
    .quad 0                 /* text_offset (patched by build) */
    .quad 0                 /* image_size (patched) */
    .quad 0                 /* flags (patched) */
    .quad 0                 /* res2 */
    .quad 0                 /* res3 */
    .quad 0                 /* res4 */
    .word 0x644d5241        /* magic ARMd */
    .word 0

.balign 4
_start_real:
    msr daifset, #0xf
    mrs x0, CurrentEL
    cmp x0, #8
    b.eq 1f
    /* EL1 */
    mrs x1, sctlr_el1
    bic x1, x1, #0x1
    bic x1, x1, #0x4
    bic x1, x1, #0x800
    msr sctlr_el1, x1
    tlbi vmalle1
    dsb sy
    isb
    adrp x1, vectors_el1
    add  x1, x1, :lo12:vectors_el1
    msr vbar_el1, x1
    b    2f
1:
    mrs x1, sctlr_el2
    bic x1, x1, #0x1
    bic x1, x1, #0x4
    bic x1, x1, #0x800
    msr sctlr_el2, x1
    tlbi alle2
    dsb sy
    isb
    adrp x1, vectors_el2
    add  x1, x1, :lo12:vectors_el2
    msr vbar_el2, x1
2:
    ldr x9, =0x85f00000
    mov sp, x9
    /* clear bss */
    ldr x20, =__bss_start
    ldr x21, =__bss_end
3:  cmp x20, x21
    b.hs 4f
    str xzr, [x20], #8
    b   3b
4:  bl main
5:  wfi
    b   5b

.balign 11
vectors_el1:
    .rept 16
    b sync_fault
    .balign 128
    .endr
.balign 11
vectors_el2:
    .rept 16
    b sync_fault
    .balign 128
    .endr

.balign 4
.global sync_fault
sync_fault:
    /* record esr/far/elr and halt; draw red screen banner */
    ldr x0, =0x86005000
    mrs x1, esr_el1
    str x1, [x0]
    mrs x1, far_el1
    str x1, [x0, #8]
    mrs x1, elr_el1
    str x1, [x0, #16]
    mov x2, #0x20
    mov w3, #0xff00
    movk w3, #0x00ff, lsl #0
    /* red = 0xFF0000FF? use bright red ARGB 0xFFFF0000 */
    ldr w3, =0xffff0000
    ldr x4, =0x9d400000
    mov x5, #0
1:  cmp x5, #200
    b.ge 3f
    mov x6, #0
2:  str w3, [x4, x6, lsl #2]
    add x6, x6, #1
    cmp x6, #1080
    b.lt 2b
    add x4, x4, #4320
    add x5, x5, #1
    b   1b
3:  wfi
    b   3b

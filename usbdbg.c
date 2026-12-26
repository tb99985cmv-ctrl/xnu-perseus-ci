/* usbdbg: minimal DWC3 device-mode attach (milestone 1: bus attach test)
 * miracle: no interrupts, MMIO via identity-mapped physical addresses
 * loaded into __TEXT_EXEC cave VA 0xfffffff00c229154 (PA 0x85265154)
 */
typedef unsigned int u32;
typedef unsigned long long u64;

#define DW 0x0A600000u          /* qcom dwc3 wrapper; core regs at +0xc100 */
#define R(o) (*(volatile u32 *)(DW + (o)))

#define GCTL       0xC110
#define GSTS       0xC118
#define GSNPSID    0xC120
#define USBPHYCFG  0xC200
#define TXFIFOSZ0  0xC300
#define GEVNTADR0  0xC400
#define GEVNTSIZ0  0xC408
#define GEVNTCOUNT0 0xC40C
#define DCFG       0xC700
#define DCTL       0xC704
#define DEVTEN     0xC708
#define DSTS       0xC70C
#define DALEPENA   0xC720

#define RING_PA    0x85266000ULL   /* 4 KiB event ring, inside the cave */

static void save_status(u32 v) { *(volatile u32 *)(0x85265154u + 0xE00u) = v; }

void usbdbg_body(void)
{
    u32 id = R(GSNPSID);
    if (id == 0 || id == 0xffffffffu) { save_status(0xD1D1D1D1u); return; }
    save_status(id);

    /* force device mode */
    R(GCTL) = R(GCTL) & ~0x3000u;
    /* high-speed device, address 0 */
    R(DCFG) = (R(DCFG) & ~0x7u) | 0x1u;
    R(DCFG) = R(DCFG) & ~(0x7Fu << 25);

    save_status(id | 0x01000000u);

    /* event ring */
    R(GEVNTADR0) = (u32)RING_PA;
    R(GEVNTADR0 + 4) = (u32)(RING_PA >> 32);
    R(GEVNTSIZ0) = 4096u;
    R(GEVTENCOUNT_SAFE_DUMMY);
    R(DEVTEN) = 0x1FFu;

    /* soft disconnect -> re-enumerate */
    R(DCTL) = R(DCTL) & ~0x1u;
    for (volatile u32 i = 0; i < 200000u; i++) { }
    /* run */
    R(DCTL) = R(DCTL) | 0x1u;

    save_status(id | 0x02000000u);
    /* poll a bit so the host can start enumeration */
    for (volatile u32 i = 0; i < 4000000u; i++) {
        u32 c = R(GEVTCOUNT0);
        if (c & 0x0000FFFCu) save_status(id | 0x04000000u | (c & 0xFFFCu));
    }
    save_status(id | 0x08000000u);
}

__attribute__((naked, used)) void usbdbg_entry(void)
{
    __asm__ volatile(
        "sub sp, sp, #0x110\n"
        "stp x0, x1, [sp, #0x00]\n"
        "stp x2, x3, [sp, #0x10]\n"
        "stp x4, x5, [sp, #0x20]\n"
        "stp x6, x7, [sp, #0x30]\n"
        "stp x8, x9, [sp, #0x40]\n"
        "stp x10, x11, [sp, #0x50]\n"
        "stp x12, x13, [sp, #0x60]\n"
        "stp x14, x15, [sp, #0x70]\n"
        "stp x16, x17, [sp, #0x80]\n"
        "stp x18, x19, [sp, #0x90]\n"
        "stp x20, x21, [sp, #0xa0]\n"
        "stp x22, x23, [sp, #0xb0]\n"
        "stp x24, x25, [sp, #0xc0]\n"
        "stp x26, x27, [sp, #0xd0]\n"
        "stp x28, x29, [sp, #0xe0]\n"
        "stp x30, xzr, [sp, #0xf0]\n"
        "mrs x0, nzcv\n"
        "str x0, [sp, #0x100]\n"
        "bl usbdbg_body\n"
        "ldr x0, [sp, #0x100]\n"
        "msr nzcv, x0\n"
        "ldp x30, xzr, [sp, #0xf0]\n"
        "ldp x28, x29, [sp, #0xe0]\n"
        "ldp x26, x27, [sp, #0xd0]\n"
        "ldp x24, x25, [sp, #0xc0]\n"
        "ldp x22, x23, [sp, #0xb0]\n"
        "ldp x20, x21, [sp, #0xa0]\n"
        "ldp x18, x19, [sp, #0x90]\n"
        "ldp x16, x17, [sp, #0x80]\n"
        "ldp x14, x15, [sp, #0x70]\n"
        "ldp x12, x13, [sp, #0x60]\n"
        "ldp x10, x11, [sp, #0x50]\n"
        "ldp x8, x9, [sp, #0x40]\n"
        "ldp x6, x7, [sp, #0x30]\n"
        "ldp x4, x5, [sp, #0x20]\n"
        "ldp x2, x3, [sp, #0x10]\n"
        "ldp x0, x1, [sp, #0x00]\n"
        "add sp, sp, #0x110\n"
        "ret\n"
    );
}

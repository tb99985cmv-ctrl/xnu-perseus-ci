typedef unsigned int u32;
typedef unsigned long long u64;

#define DW   0x0A600000u
#define GCC  0x00100000u
#define QPHY 0x088E2000u
#define R(o)  (*(volatile u32 *)(DW + (o)))
#define R32(a) (*(volatile u32 *)(a))

#define GCTL        0xC110
#define GSNPSID     0xC120
#define GUSB2PHYCFG 0xC200
#define GEVNTADR0   0xC400
#define GEVNTSIZ0   0xC408
#define GEVNTCOUNT0 0xC40C
#define DCFG        0xC700
#define DCTL        0xC704
#define DEVTEN      0xC708
#define DSTS        0xC70C

#define GCC_USB30_PRIM_MASTER     (GCC + 0xF00C)
#define GCC_USB30_PRIM_SLEEP      (GCC + 0xF010)
#define GCC_USB30_PRIM_MOCK_UTMI  (GCC + 0xF014)
#define QPHY_PORT_POWERDOWN       (QPHY + 0x210)
#define QPHY_PLL_STATUS           (QPHY + 0x1A0)

#define RING_PA 0x85266000ULL
#define STATUS_PA 0x85265F54u

static void st(u32 v) { R32(STATUS_PA) = v; }
void usbdbg_body(void)
{
    u32 id, i;

    /* 1. GCC: enable USB30_PRIM master / sleep / mock-utmi branches */
    R32(GCC_USB30_PRIM_MASTER)    = R32(GCC_USB30_PRIM_MASTER) | 1u;
    R32(GCC_USB30_PRIM_SLEEP)     = R32(GCC_USB30_PRIM_SLEEP) | 1u;
    R32(GCC_USB30_PRIM_MOCK_UTMI) = R32(GCC_USB30_PRIM_MOCK_UTMI) | 1u;
    for (i = 0; i < 20000u; i++) { }
    st(0xC10C0001u);

    /* 2. QUSB2 PHY: power up + wait PLL lock */
    R32(QPHY_PORT_POWERDOWN) = R32(QPHY_PORT_POWERDOWN) & ~1u;
    for (i = 0; i < 20000u; i++) { }
    u32 lock = 0;
    for (i = 0; i < 200000u; i++) {
        if (R32(QPHY_PLL_STATUS) & 0x20u) { lock = 1; break; }
    }
    st(0xC2100000u | (lock ? 0x1000u : 0u) | (R32(QPHY_PLL_STATUS) & 0xFFu));

    /* 3. DWC3 core */
    id = R(GSNPSID);
    st(0xC3100000u | (id & 0xFFFFu));
    R(GCTL) = R(GCTL) & ~0x3000u;
    R(DCFG) = (R(DCFG) & ~0x7u) | 0x1u;
    R(DCFG) = R(DCFG) & ~(0x7Fu << 25);
    R(GEVNTADR0) = (u32)RING_PA;
    R(GEVNTADR0 + 4) = (u32)(RING_PA >> 32);
    R(GEVNTSIZ0) = 4096u;
    R(DEVTEN) = 0x1FFu;

    /* 4. requeue enumeration */
    R(DCTL) = R(DCTL) & ~0x1u;
    for (i = 0; i < 400000u; i++) { }
    R(DCTL) = R(DCTL) | 0x1u;
    st(0xC4100000u | (id & 0xFFFFu));

    for (i = 0; i < 6000000u; i++) {
        u32 c = R(GEVNTCOUNT0);
        if (c & 0xFFFCu) { st(0xC5100000u | (c & 0xFFFCu)); break; }
    }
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

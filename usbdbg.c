typedef unsigned int u32;
#define DW     0x0A600000u
#define GCC    0x00100000u
#define QPHY   0x088E2000u
#define R(o)    (*(volatile u32 *)(DW + (o)))
#define RA(a)   (*(volatile u32 *)(a))
#define GCTL   0xC110
#define GSNPSID 0xC120
#define GUSB2PHYCFG 0xC200
#define GUSB3PIPECTL 0xC2C0
#define GEVNTADR0 0xC400
#define GEVNTSIZ0 0xC408
#define GEVNTCOUNT0 0xC40C
#define DCFG   0xC700
#define DCTL   0xC704
#define DEVTEN 0xC708
#define RING_PA 0x85266000ULL
#define STATUS_PA 0x85265F54u

struct pv { u32 off; u32 val; };
static const struct pv qphy_v2[] = {
{0x00,0x03},{0x0c,0x7c},{0x10,0x80},{0x14,0x0a},{0x1c,0x19},
{0x194,0x40},{0x198,0x20},{0x214,0x21},{0x220,0x00},{0x224,0x58},
{0x240,0x30},{0x244,0x29},{0x248,0xca},{0x24c,0x04},{0x250,0x03},{0x23c,0x00}
};
static void st(u32 v){ RA(STATUS_PA) = v; }

void usbdbg_body(void){
 u32 i,id,lock=0,pll=0;
 /* GCC: clkref + aggre axi + usb30 prim branches */
 RA(GCC+0x8C008) |= 1u;
 RA(GCC+0x8201C) |= 1u;
 RA(GCC+0xF00C) |= 1u; RA(GCC+0xF010) |= 1u; RA(GCC+0xF014) |= 1u;
 for(i=0;i<50000u;i++){}
 st(0xC1A00001u);
 /* QUSB2 PHY: clamp/powerdown, program v2 tbl, then release powerdown */
 RA(QPHY+0x210) = 0x23u;
 for(i=0;i<2000u;i++){}
 for(i=0;i<(u32)(sizeof(qphy_v2)/sizeof(qphy_v2[0]));i++){
   RA(QPHY+qphy_v2[i].off) = qphy_v2[i].val;
 }
 for(i=0;i<5000u;i++){}
 RA(QPHY+0x210) = 0x22u;   /* clear POWER_DOWN, keep clamp/freeze */
 for(i=0;i<60000u;i++){ pll = RA(QPHY+0x1A0); if(pll & 0x20u){ lock=1; break; } }
 st(0xC2000000u | (lock?0x1000u:0u) | (pll & 0xFFu));
 if(!lock) return;
 /* DWC3 core: device mode, HS only, event ring, requeue */
 id = R(GSNPSID);
 st(0xC3000000u | (id & 0xFFFFu));
 R(GCTL) = R(GCTL) & ~0x3000u;
 R(GUSB3PIPECTL) = R(GUSB3PIPECTL) | (1u<<17);   /* U2SSDis: no SS pipe */
 R(GUSB2PHYCFG) = (R(GUSB2PHYCFG) & ~(1u<<6)) | (1u<<8); /* HS, no suspend */
 R(DCFG) = (R(DCFG) & ~0x7u) | 0x1u;
 R(DCFG) = R(DCFG) & ~(0x7Fu << 25);
 R(GEVNTADR0) = (u32)RING_PA; R(GEVNTADR0+4) = (u32)(RING_PA>>32);
 R(GEVNTSIZ0) = 4096u; R(DEVTEN) = 0x1FFu;
 R(DCTL) = R(DCTL) & ~0x1u;
 for(i=0;i<300000u;i++){}
 R(DCTL) = R(DCTL) | 0x1u;
 st(0xC4000000u | (id & 0xFFFFu));
 for(i=0;i<8000000u;i++){
   u32 c = R(GEVNTCOUNT0);
   if(c & 0xFFFCu){ st(0xC5000000u | (c & 0xFFFCu)); break; }
 }
}

__attribute__((naked, used)) void usbdbg_entry(void){
 __asm__ volatile(
  "sub sp, sp, #0x110\n"
  "stp x0, x1, [sp, #0x00]\n" "stp x2, x3, [sp, #0x10]\n"
  "stp x4, x5, [sp, #0x20]\n" "stp x6, x7, [sp, #0x30]\n"
  "stp x8, x9, [sp, #0x40]\n" "stp x10, x11, [sp, #0x50]\n"
  "stp x12, x13, [sp, #0x60]\n" "stp x14, x15, [sp, #0x70]\n"
  "stp x16, x17, [sp, #0x80]\n" "stp x18, x19, [sp, #0x90]\n"
  "stp x20, x21, [sp, #0xa0]\n" "stp x22, x23, [sp, #0xb0]\n"
  "stp x24, x25, [sp, #0xc0]\n" "stp x26, x27, [sp, #0xd0]\n"
  "stp x28, x29, [sp, #0xe0]\n" "stp x30, xzr, [sp, #0xf0]\n"
  "mrs x0, nzcv\n" "str x0, [sp, #0x100]\n"
  "bl usbdbg_body\n"
  "ldr x0, [sp, #0x100]\n" "msr nzcv, x0\n"
  "ldp x30, xzr, [sp, #0xf0]\n" "ldp x28, x29, [sp, #0xe0]\n"
  "ldp x26, x27, [sp, #0xd0]\n" "ldp x24, x25, [sp, #0xc0]\n"
  "ldp x22, x23, [sp, #0xb0]\n" "ldp x20, x21, [sp, #0xa0]\n"
  "ldp x18, x19, [sp, #0x90]\n" "ldp x16, x17, [sp, #0x80]\n"
  "ldp x14, x15, [sp, #0x70]\n" "ldp x12, x13, [sp, #0x60]\n"
  "ldp x10, x11, [sp, #0x50]\n" "ldp x8, x9, [sp, #0x40]\n"
  "ldp x6, x7, [sp, #0x30]\n" "ldp x4, x5, [sp, #0x20]\n"
  "ldp x2, x3, [sp, #0x10]\n" "ldp x0, x1, [sp, #0x00]\n"
  "add sp, sp, #0x110\n"
  "ret\n");
}

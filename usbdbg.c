typedef unsigned int u32;
#define DW     0x0A600000u
#define GCC    0x00100000u
#define QPHY   0x088E2000u
#define FB     0x9D400000u
#define FBSTRIDE 4320u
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

static void px(u32 x, u32 y, u32 c){ RA(FB + y*FBSTRIDE + x*4u) = c; }
static void blk(u32 x0, u32 y0, u32 w, u32 h, u32 c){
  u32 x,y; for(y=y0;y<y0+h;y+=2){ for(x=x0;x<x0+w;x+=2){ px(x,y,c); px(x+1,y,c); px(x,y+1,c); px(x+1,y+1,c);} }
}
/* stage bar: N blocks lit; status bits shown above as 8 blocks (white=1) */
static void draw(u32 stage, u32 bits){
  u32 i;
  blk(0, 900, 1080, 60, 0xFF000000u);
  for(i=0;i<stage && i<8;i++) blk(20 + i*130, 900, 110, 60, 0xFFFFFFFFu);
  blk(0, 1000, 1080, 60, 0xFF000000u);
  for(i=0;i<8;i++) if(bits & (1u<<i)) blk(20 + i*130, 1000, 110, 60, 0xFF00FF00u);
}

void usbdbg_body(void){
 u32 i,id,pll=0,g=0;
 draw(1, 0);
 RA(GCC+0x8C008) |= 1u; RA(GCC+0x8201C) |= 1u;
 RA(GCC+0xF00C) |= 1u; RA(GCC+0xF010) |= 1u; RA(GCC+0xF014) |= 1u;
 draw(2, 1);
 RA(QPHY+0x210) = 0x23u;
 for(i=0;i<2000u;i++){}
 RA(QPHY+0x00) = 0x03u; RA(QPHY+0x0C) = 0x7Cu; RA(QPHY+0x10) = 0x80u;
 RA(QPHY+0x14) = 0x0Au; RA(QPHY+0x1C) = 0x19u; RA(QPHY+0x194) = 0x40u;
 RA(QPHY+0x198) = 0x20u; RA(QPHY+0x214) = 0x21u; RA(QPHY+0x220) = 0x00u;
 RA(QPHY+0x224) = 0x58u; RA(QPHY+0x240) = 0x30u; RA(QPHY+0x244) = 0x29u;
 RA(QPHY+0x248) = 0xCAu; RA(QPHY+0x24C) = 0x04u; RA(QPHY+0x250) = 0x03u;
 RA(QPHY+0x23C) = 0x00u;
 draw(3, 3);
 RA(QPHY+0x210) = 0x22u;
 for(i=0;i<80000u;i++){ pll = RA(QPHY+0x1A0); if(pll & 0x20u){ g=1; break; } }
 draw(4, g ? (3u|0x10u) : 3u);
 id = R(GSNPSID);
 if(id == 0u || id == 0xFFFFFFFFu){
   draw(5, 0x20u | (g?0x10u:0u) | ((id==0u)?0x40u:0x80u));
   return;
 }
 draw(5, 0xC0u | (g?0x10u:0u));
 R(GCTL) = R(GCTL) & ~0x3000u;
 R(GUSB3PIPECTL) = R(GUSB3PIPECTL) | (1u<<17);
 R(GUSB2PHYCFG) = (R(GUSB2PHYCFG) & ~(1u<<6)) | (1u<<8);
 R(DCFG) = (R(DCFG) & ~0x7u) | 0x1u;
 R(DCFG) = R(DCFG) & ~(0x7Fu << 25);
 R(GEVNTADR0) = (u32)RING_PA; R(GEVNTADR0+4) = (u32)(RING_PA>>32);
 R(GEVNTSIZ0) = 4096u; R(DEVTEN) = 0x1FFRu;
 draw(6, 0xC0u | (g?0x10u:0u));
 R(DCTL) = R(DCTL) & ~0x1u;
 for(i=0;i<300000u;i++){}
 R(DCTL) = R(DCTL) | 0x1u;
 draw(7, 0xC0u | (g?0x10u:0u) | 0x100u);
 for(i=0;i<8000000u;i++){
   u32 c = R(GEVNTCOUNT0);
   if(c & 0xFFFCu){ draw(8, 0xC0u | (g?0x10u:0u) | 0x100u | 0x200u); break; }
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

typedef unsigned int u32;
typedef unsigned long long u64;

/* XNU kernel linear map: VA = PA + L (verified against cave VA/PA and loader VA/PA) */
#define L (0xFFFFFFF086FC4000ULL)
#define KVA(pa) ((u64)(pa) + L)

#define DW_PA    0x0A600000ULL
#define GCC_PA   0x00100000ULL
#define QPHY_PA  0x088E2000ULL
#define FB_PA    0x9D400000ULL

#define DWr(o)   (*(volatile u32 *)(KVA(DW_PA + (o))))
#define GC(o)    (*(volatile u32 *)(KVA(GCC_PA + (o))))
#define QPr(o)   (*(volatile u32 *)(KVA(QPHY_PA + (o))))
#define FBW(i)   (*(volatile u32 *)(KVA(FB_PA) + (u64)(i)*4u))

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

#define FBSTRIDE (1080u)
static void blk(u32 x0, u32 y0, u32 w, u32 h, u32 c){
  u32 x,y; for(y=y0;y<y0+h;y+=2){ for(x=x0;x<x0+w;x+=2){ FBW(y*FBSTRIDE+x)=c; FBW(y*FBSTRIDE+x+1)=c; FBW((y+1)*FBSTRIDE+x)=c; FBW((y+1)*FBSTRIDE+x+1)=c; } }
}
/* stage count -> white blocks on row1; 16 status bits -> two rows of 8 green blocks */
static void draw(u32 stage, u32 bits){
  u32 i;
  blk(0, 1800, 1080, 60, 0xFF000000u);
  for(i=0;i<stage && i<8;i++) blk(20 + i*130, 1800, 110, 60, 0xFFFFFFFFu);
  blk(0, 1900, 1080, 60, 0xFF000000u);
  for(i=0;i<8;i++) if(bits & (1u<<i)) blk(20 + i*130, 1900, 110, 60, 0xFF00FF00u);
  blk(0, 2000, 1080, 60, 0xFF000000u);
  for(i=0;i<8;i++) if(bits & (1u<<(8+i))) blk(20 + i*130, 2000, 110, 60, 0xFF00FF00u);
}

void usbdbg_body(void){
  u32 i,id,pll=0,g=0,c=0;
  draw(1, 0);
  GC(0x8C008) |= 1u; GC(0x8201C) |= 1u;
  GC(0xF00C) |= 1u; GC(0xF010) |= 1u; GC(0xF014) |= 1u;
  draw(2, 1);
  QPr(0x210) = 0x23u;
  for(i=0;i<2000u;i++){}
  QPr(0x00) = 0x03u; QPr(0x0C) = 0x7Cu; QPr(0x10) = 0x80u;
  QPr(0x14) = 0x0Au; QPr(0x1C) = 0x19u; QPr(0x194) = 0x40u;
  QPr(0x198) = 0x20u; QPr(0x214) = 0x21u; QPr(0x220) = 0x00u;
  QPr(0x224) = 0x58u; QPr(0x240) = 0x30u; QPr(0x244) = 0x29u;
  QPr(0x248) = 0xCAu; QPr(0x24C) = 0x04u; QPr(0x250) = 0x03u;
  QPr(0x23C) = 0x00u;
  draw(3, 3);
  QPr(0x210) = 0x22u;
  for(i=0;i<80000u;i++){ pll = QPr(0x1A0); if(pll & 0x20u){ g=1; break; } }
  draw(4, g ? 0x10u : 0u);
  id = DWr(GSNPSID);
  draw(5, 0x100u | (g?0x10u:0u) | ((id==0u)?0x40u:0u) | ((id==0xFFFFFFFFu)?0x80u:0u));
  if(id==0u || id==0xFFFFFFFFu) return;
  DWr(GCTL) = DWr(GCTL) & ~0x3000u;
  DWr(GUSB3PIPECTL) = DWr(GUSB3PIPECTL) | (1u<<17);
  DWr(GUSB2PHYCFG) = (DWr(GUSB2PHYCFG) & ~(1u<<6)) | (1u<<8);
  DWr(DCFG) = (DWr(DCFG) & ~0x7u) | 0x1u;
  DWr(DCFG) = DWr(DCFG) & ~(0x7Fu << 25);
  DWr(GEVNTADR0) = (u32)KVA(RING_PA); DWr(GEVNTADR0+4) = (u32)(KVA(RING_PA)>>32);
  DWr(GEVNTSIZ0) = 4096u; DWr(DEVTEN) = 0x1FFu;
  draw(6, 0x200u | (g?0x10u:0u));
  DWr(DCTL) = DWr(DCTL) & ~0x1u;
  for(i=0;i<300000u;i++){}
  DWr(DCTL) = DWr(DCTL) | 0x1u;
  draw(7, 0x400u | (g?0x10u:0u));
  for(i=0;i<8000000u;i++){
    c = DWr(GEVNTCOUNT0);
    if(c & 0xFFFCu){ draw(8, 0x800u | (g?0x10u:0u)); break; }
  }
}

__attribute__((used)) void usbdbg_entry(void){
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

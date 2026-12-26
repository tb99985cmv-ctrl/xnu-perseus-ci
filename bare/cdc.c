typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;
typedef unsigned long long u64;

/* ---------------- fixed physical buffers (MMU is OFF: VA==PA) ---------------- */
#define RING_BASE   0x86000000u
#define TRB_AREA    0x86001000u   /* TRB array: slot per purpose, 16B each */
#define SETUP_BUF   0x86002000u
#define BOUNCE_BUF  0x86002100u
#define LINE_BUF    0x86002200u
#define RX_BUF      0x86002400u
#define DBG_BASE    0x86005000u
#define FB_BASE     0x9d400000u

/* ---------------- DWC3 register offsets ---------------- */
#define DWBASE      0x0A600000u
#define REG(o)      (*(volatile u32 *)(DWBASE + (o)))
#define GCTL        0xC110
#define GSNPSID     0xC120
#define GUSB2PHYCFG 0xC200
#define GUSB3PIPECTL 0xC2C0
#define GTXFIFOSIZ(n) (0xC300 + 4*(n))
#define GEVNTADRLO  0xC400
#define GEVNTADRHI  0xC404
#define GEVNTSIZ    0xC408
#define GEVNTCOUNT  0xC40C
#define DCFG        0xC700
#define DCTL        0xC704
#define DEVTEN      0xC708
#define DSTS        0xC70C
#define DALEPENA    0xC720
#define DEP(n)      (0xC800 + 16*(n))
#define DEPCMDPAR2(n) (DEP(n) + 0x00)
#define DEPCMDPAR1(n) (DEP(n) + 0x04)
#define DEPCMDPAR0(n) (DEP(n) + 0x08)
#define DEPCMD(n)     (DEP(n) + 0x0c)

#define DCTL_RUN_STOP BIT(31)
#define DCTL_CSFTRST  BIT(30)

static inline u32 BIT(u32 n){ return 1u << n; }

/* ---------------- GCC / QUSB2 ---------------- */
#define GCC_BASE    0x00100000u
#define QPHY_BASE   0x088E2000u
#define GCCR(o)     (*(volatile u32 *)(GCC_BASE + (o)))
#define QPHYR(o)    (*(volatile u32 *)(QPHY_BASE + (o)))

/* TRB ctrl */
#define TRB_HWO   BIT(0)
#define TRB_LST   BIT(1)
#define TRB_CHN   BIT(2)
#define TRB_IOC   BIT(11)
#define TRB_IMI   BIT(10)
#define TRB_NORMAL    (1u << 4)
#define TRB_CSETUP    (2u << 4)
#define TRB_CSTAT2    (3u << 4)
#define TRB_CSTAT3    (4u << 4)
#define TRB_CDATA     (5u << 4)

struct trb { u32 bpl, bph, size, ctrl; };

/* EP numbering: physical = (epnum<<1)|dir ; ep0: out=0 in=1 */
#define EP0_OUT 0
#define EP0_IN  1
#define EP_BOUT 2   /* USB 0x01 bulk OUT -> phys 2 */
#define EP_BIN  3   /* USB 0x81 bulk IN  -> phys 3 */
#define EP_NIN  5   /* USB 0x82 int IN   -> phys 5 */

/* TRB slots (one active TRB per purpose; sufficient for polling control + echo) */
static struct trb * const T_EP0OUT  = (struct trb *)(TRB_AREA + 0x00);
static struct trb * const T_EP0IN   = (struct trb *)(TRB_AREA + 0x40);
static struct trb * const T_BOUT    = (struct trb *)(TRB_AREA + 0x80);
static struct trb * const T_BIN     = (struct trb *)(TRB_AREA + 0xC0);

static volatile u32 started[16];
static u32 rsc[16];

/* ---------------- debug helpers (screen + memory) ---------------- */
static void dsb(void){ __asm__ volatile("dsb sy" ::: "memory"); }
static void dmb(void){ __asm__ volatile("dmb sy" ::: "memory"); }
static void udelay(u32 us){
    /* approx loop, no timer dependency */
    volatile u32 n = us * 30u;
    while (n--) __asm__ volatile("nop");
}
static void fb_bar(u32 row, u32 count, u32 color){
    volatile u32 *fb = (volatile u32 *)(FB_BASE + (u64)row * 4320u);
    u32 x, y;
    for (y = 0; y < 40; y++) {
        for (x = 0; x < 1080; x++) fb[x] = 0xff000000u;
        fb += 1080;
    }
    fb = (volatile u32 *)(FB_BASE + (u64)row * 4320u);
    for (u32 b = 0; b < count && b < 8; b++) {
        for (y = 0; y < 32; y++) {
            volatile u32 *p = fb + (y * 1080) + b * 130 + 20;
            for (x = 0; x < 100; x++) p[x] = color;
        }
    }
}
static void dbg_put(u32 idx, u32 v){ *(volatile u32 *)(DBG_BASE + idx * 4u) = v; }

/* ---------------- descriptors (CDC-ACM) ---------------- */
static const u8 dev_desc[18] = {
    18, 1, 0x00, 0x02, 0x02, 0x00, 0x00, 64,
    0x25, 0x05, 0xA7, 0xA4, 0x00, 0x01, 1, 2, 3, 1
};
static const u8 cfg_desc[] = {
    9, 2, 75, 0, 2, 1, 0, 0x80, 0x32,
    8, 0x0b, 0, 2, 0x02, 0x02, 0x01, 0,
    9, 4, 0, 0, 1, 0x02, 0x02, 0x01, 0,
    5, 0x24, 0x00, 0x10, 0x01,
    5, 0x24, 0x01, 0x00, 1,
    4, 0x24, 0x02, 0x02,
    5, 0x24, 0x06, 0, 1,
    7, 5, 0x82, 0x03, 16, 0, 16,
    9, 4, 1, 0, 2, 0x0a, 0x00, 0x00, 0,
    7, 5, 0x01, 0x02, 0x00, 0x02, 0,
    7, 5, 0x81, 0x02, 0x00, 0x02, 0
};
static const u8 str_lang[4] = { 4, 3, 0x09, 0x04 };
/* UTF16LE strings */
static const u16 str_manu[] = { 12, (12<<8)|3, 'D','o','u','b','a','o','U','S','B','1' };
/* build proper UTF16 strings at runtime instead */
static u8 sbuf[256];
static const char *s_manu = "Doubao";
static const char *s_prod = "MIX3-CDC";
static const char *s_ser  = "PERSEUS001";

/* line coding: 115200 8N1 */
static u8 line_coding[7] = { 0x00, 0xC2, 0x01, 0x00, 0x00, 0x00, 0x08 };

static int configured = 0;
static u32 ep0_state = 0; /* 0=SETUP, 1=DATA_IN, 2=DATA_OUT, 3=STATUS */
static int three_stage = 0;
static int status_ep = 1;
static int status_queued = 0;
static u16 pending_set_addr = 0;
static u32 last_req = 0;
static u32 ev_total = 0, setup_count = 0;

/* ---------------- endpoint commands ---------------- */
static u32 ep_cmd(u32 phys, u32 cmd, u32 p0, u32 p1, u32 p2){
    REG(DEPCMDPAR2(phys)) = p2;
    REG(DEPCMDPAR1(phys)) = p1;
    REG(DEPCMDPAR0(phys)) = p0;
    dsb();
    REG(DEPCMD(phys)) = cmd | BIT(10); /* CMDACT */
    dsb();
    u32 guard = 1000000u;
    while (guard--) {
        u32 v = REG(DEPCMD(phys));
        if (!(v & BIT(10))) return v;
    }
    return REG(DEPCMD(phys));
}

static void set_cfg_dep(u32 phys, u32 type, u32 mps, u32 dir){
    u32 p0 = (type << 1) | (mps << 3);
    u32 p1 = BIT(8) | (phys << 25);            /* XFER_COMPLETE_EN + EP_NUMBER(phys) */
    if (type == 0) p1 |= BIT(10);              /* XFER_NOT_READY_EN for control */
    else           p1 |= BIT(9);               /* XFER_IN_PROGRESS_EN */
    if (dir) p0 |= ((phys >> 1) << 17);        /* FIFO_NUMBER */
    u32 r = ep_cmd(phys, 0x01, p0, p1, 0);     /* SETEPCONFIG */
    dbg_put(10 + phys, r);
    ep_cmd(phys, 0x02, 1, 0, 0);               /* SETTRANSFRESOURCE: 1 resource */
    REG(DALEPENA) = REG(DALEPENA) | (1u << phys);
    dsb();
}

static void start_trb(u32 phys, struct trb *t, u32 dir){
    u32 r;
    if (started[phys]) return;
    u32 p0 = (u32)((u64)t >> 32);
    u32 p1 = (u32)(u64)t;
    r = ep_cmd(phys, 0x06, p0, p1, 0);         /* STARTTRANSFER */
    started[phys] = 1;
    rsc[phys] = (r >> 16) & 0x7f;
    dbg_put(20 + phys, r);
}

static void trb_fill(struct trb *t, u32 addr, u32 len, u32 type){
    t->bpl = addr;
    t->bph = 0;
    t->size = len;
    t->ctrl = type | TRB_HWO | TRB_IMI | TRB_IOC | TRB_LST;
    dsb();
}

static void ep0_out_start(void){
    trb_fill(T_EP0OUT, SETUP_BUF, 8, TRB_CSETUP);
    start_trb(EP0_OUT, T_EP0OUT, 0);
}

static void do_status(void){
    u32 type = three_stage ? TRB_CSTAT3 : TRB_CSTAT2;
    trb_fill((status_ep ? T_EP0IN : T_EP0OUT), SETUP_BUF, 0, type);
    ep0_state = 3;
    status_queued = 1;
    start_trb(status_ep, (status_ep ? T_EP0IN : T_EP0OUT), status_ep ? 1 : 0);
}

static void do_data_in(u32 buf_addr, u32 len){
    if (len == 0) { status_ep = 1; three_stage = 0; do_status(); return; }
    if (len > 512) len = 512;
    trb_fill(T_EP0IN, buf_addr, len, TRB_CDATA);
    ep0_state = 1;
    start_trb(EP0_IN, T_EP0IN, 1);
}

static void stall_ep0(void){
    ep_cmd(EP0_OUT, 0x04, 0, 0, 0); /* SETSTALL */
    ep_cmd(EP0_IN, 0x04, 0, 0, 0);
}

/* string descriptor builder */
static u32 make_str(const char *s){
    u32 n = 0; while (s[n]) n++;
    u32 total = 2 + n * 2;
    sbuf[0] = (u8)total; sbuf[1] = 3;
    for (u32 i = 0; i < n; i++) { sbuf[2 + i * 2] = (u8)s[i]; sbuf[3 + i * 2] = 0; }
    return total;
}

static void config_data_eps(void){
    /* DEPSTARTCFG resource_index=2 to reset non-control resources */
    ep_cmd(EP0_OUT, 0x09 | (2u << 16), 0, 0, 0);
    set_cfg_dep(EP_BOUT, 2, 512, 0);
    set_cfg_dep(EP_BIN,  2, 512, 1);
    set_cfg_dep(EP_NIN,  3, 16,  1);
    configured = 1;
}

static void handle_setup(void){
    volatile u8 *b = (volatile u8 *)SETUP_BUF;
    u32 bm = b[0], req = b[1];
    u32 wValue = b[2] | (b[3] << 8);
    u32 wLength = b[6] | (b[7] << 8);
    setup_count++;
    last_req = bm | (req << 8) | (wLength << 16);
    dbg_put(1, last_req); dbg_put(2, setup_count);
    three_stage = (wLength != 0);
    status_queued = 0;

    if ((bm & 0x60) == 0x20) {
        /* CDC class requests */
        if (req == 0x20 && wLength) {          /* SET_LINE_CODING */
            ep0_state = 2; status_ep = 1;
            trb_fill(T_EP0OUT, LINE_BUF, wLength < 7 ? wLength : 7, TRB_CDATA);
            start_trb(EP0_OUT, T_EP0OUT, 0);
            return;
        }
        if (req == 0x21 && (bm & 0x80)) {      /* GET_LINE_CODING */
            for (u32 i = 0; i < 7; i++) *(volatile u8 *)(BOUNCE_BUF + i) = line_coding[i];
            do_data_in(BOUNCE_BUF, wLength < 7 ? wLength : 7);
            return;
        }
        if (wLength) {                          /* generic class IN: reply zeros */
            for (u32 i = 0; i < wLength && i < 256; i++) *(volatile u8 *)(BOUNCE_BUF + i) = 0;
            do_data_in(BOUNCE_BUF, wLength < 256 ? wLength : 256);
            return;
        }
        status_ep = 1; three_stage = 0; do_status();
        return;
    }

    if ((bm & 0x1f) == 0 && (bm & 0x80)) {      /* GET_DESCRIPTOR */
        u32 dtype = wValue >> 8, idx = wValue & 0xff;
        u32 len = 0;
        if (dtype == 1) { for (u32 i = 0; i < 18; i++) *(volatile u8 *)(BOUNCE_BUF + i) = dev_desc[i]; len = 18; }
        else if (dtype == 2) { for (u32 i = 0; i < (u32)sizeof(cfg_desc); i++) *(volatile u8 *)(BOUNCE_BUF + i) = cfg_desc[i]; len = sizeof(cfg_desc); }
        else if (dtype == 0x0f) { sbuf[0] = 5; sbuf[1] = 0x0f; sbuf[2] = 5; sbuf[3] = 0; sbuf[4] = 0; for (u32 i = 0; i < 5; i++) *(volatile u8 *)(BOUNCE_BUF + i) = sbuf[i]; len = 5; }
        else if (dtype == 3) {
            if (idx == 0) { for (u32 i = 0; i < 4; i++) sbuf[i] = str_lang[i]; len = 4; }
            else {
                const char *s = (idx == 1) ? s_manu : (idx == 2) ? s_prod : s_ser;
                u32 n = make_str(s);
                for (u32 i = 0; i < n; i++) *(volatile u8 *)(BOUNCE_BUF + i) = sbuf[i];
                len = n;
            }
            for (u32 i = 0; i < len; i++) { /* copy sbuf to bounce for lang case */ }
            if (idx == 0) { for (u32 i = 0; i < 4; i++) *(volatile u8 *)(BOUNCE_BUF + i) = str_lang[i]; }
        } else { stall_ep0(); ep0_out_start(); ep0_state = 0; return; }
        if (len > wLength) len = wLength;
        status_ep = 1;
        do_data_in(BOUNCE_BUF, len);
        return;
    }

    switch (req) {
    case 0: /* SET_ADDRESS */
        if (wValue > 127) { stall_ep0(); ep0_out_start(); ep0_state = 0; return; }
        { u32 d = REG(DCFG); d = (d & ~(0x7fu << 3)) | (wValue << 3); REG(DCFG) = d; }
        status_ep = 1; three_stage = 0; do_status();
        return;
    case 5: /* SET_CONFIGURATION */
        if (wValue == 1 && !configured) config_data_eps();
        else if (wValue == 0) configured = 0;
        status_ep = 1; three_stage = 0; do_status();
        return;
    case 6: /* SET_DESCRIPTOR -> stall */
    default:
        break;
    }
    if ((bm & 0x80) && wLength) {
        for (u32 i = 0; i < wLength && i < 256; i++) *(volatile u8 *)(BOUNCE_BUF + i) = 0;
        do_data_in(BOUNCE_BUF, wLength < 256 ? wLength : 256);
        return;
    }
    status_ep = 1; three_stage = 0; do_status();
}

static void ep0_event(u32 epn, u32 evt, u32 status){
    if (evt == 0x07) return;                     /* EPCmdCmplt */
    if (evt == 0x01) {                           /* XferComplete */
        started[epn] = 0;
        if (epn == EP0_OUT) {
            if (ep0_state == 0) {
                /* setup packet in SETUP_BUF */
                handle_setup();
            } else if (ep0_state == 2) {
                if (status & BIT(2)) { /* IOC */
                    u32 n = *(volatile u32 *)(BOUNCE_BUF); (void)n;
                }
                /* for SET_LINE_CODING copy line buffer into line_coding */
                { volatile u8 *lb = (volatile u8 *)LINE_BUF; for (u32 i = 0; i < 7; i++) line_coding[i] = lb[i]; }
                status_ep = 1; do_status();
            } else if (ep0_state == 3 && status_ep == 0) {
                status_queued = 0; ep0_state = 0;
                ep0_out_start();
            }
        } else if (epn == EP0_IN) {
            if (ep0_state == 1) {
                /* data IN sent -> status stage on OUT */
                status_ep = 0; do_status();
            } else if (ep0_state == 3) {
                status_queued = 0; ep0_state = 0;
                ep0_out_start();
            }
        }
        return;
    }
    if (evt == 0x03) {                           /* XferNotReady */
        /* status bits: 1=DATA 2=STATUS */
        u32 ph = status & 3u;
        if (ph == 2) {
            /* host ready for status phase */
            if (!status_queued && ep0_state != 3 && ep0_state != 0) {
                if (ep0_state == 1) status_ep = 0; else status_ep = 1;
                do_status();
            }
        }
        return;
    }
}

static void ep_reset_all(void){
    /* end any active transfers then disable non-ep0 eps */
    for (u32 p = 2; p < 6; p++) {
        if (started[p]) {
            ep_cmd(p, 0x08 | BIT(8), (rsc[p] & 0x7f) << 16, 0, 0);
            started[p] = 0;
        }
    }
    for (u32 p = 0; p < 2; p++) if (started[p]) {
        ep_cmd(p, 0x08 | BIT(8), (rsc[p] & 0x7f) << 16, 0, 0);
        started[p] = 0;
    }
    REG(DALEPENA) = 0;
    REG(DCFG) = REG(DCFG) & ~(0x7fu << 3);
    configured = 0; ep0_state = 0; status_queued = 0;
}

static void bus_reset(void){
    ep_reset_all();
    /* EP0 reconfig for reset speed (HS=64) */
    u32 sp = REG(DSTS) & 7u;
    u32 mps = (sp == 4u || sp == 5u) ? 512u : 64u;
    REG(DALEPENA) = 0;
    set_cfg_dep(EP0_OUT, 0, mps, 0);
    set_cfg_dep(EP0_IN,  0, mps, 1);
    ep0_state = 0; status_queued = 0;
    ep0_out_start();
    dbg_put(5, 0xBEEF0000u | sp);
}

/* poll GEVNTCOUNT and drain events */
static void service(void){
    u32 c = REG(GEVNTCOUNT);
    u32 cnt = c & 0xFFFCu;
    if (!cnt) return;
    if (cnt > 4096u) cnt = 4096u;
    static u32 lpos = 0;
    u32 left = cnt;
    while (left > 0) {
        u32 raw = *(volatile u32 *)(RING_BASE + lpos);
        lpos = (lpos + 4) % 4096u;
        left -= 4;
        ev_total++;
        dbg_put(0, ev_total);
        if (raw & 1u) {
            /* device event: type bits 11:8 */
            u32 dtype = (raw >> 8) & 0xFu;
            dbg_put(3, raw);
            if (dtype == 1u) bus_reset();
            else if (dtype == 0u) { ep_reset_all(); dbg_put(6, 0xD15C0u); }
            else if (dtype == 2u) { /* CONNECT_DONE */ if (!started[0]) ep0_out_start(); dbg_put(6, 0xC0D0u); }
        } else {
            u32 epn = (raw >> 1) & 0x1Fu;
            u32 evt = (raw >> 6) & 0xFu;
            u32 status = (raw >> 12) & 0xFu;
            if (epn < 16) ep0_event(epn, evt, status);
        }
    }
    /* acknowledge */
    REG(GEVNTCOUNT) = cnt;
    dmb();
}

/* one-shot non-blocking bulk OUT rearm + echo back on bulk IN */
static int bout_armed = 0, bin_busy = 0;
static void bulk_poll(void){
    if (!configured) return;
    if (!bout_armed && !started[EP_BOUT]) {
        trb_fill(T_BOUT, RX_BUF, 512, TRB_NORMAL);
        start_trb(EP_BOUT, T_BOUT, 0);
        bout_armed = 1;
    }
    if (!bin_busy && !started[EP_BIN]) {
        /* periodic greeting */
        const char *msg = "UNIXNU-CDC-ACM ALIVE\r\n";
        u32 n = 0; while (msg[n]) n++;
        volatile u8 *d = (volatile u8 *)(BOUNCE_BUF + 0x400);
        for (u32 i = 0; i < n; i++) d[i] = (u8)msg[i];
        trb_fill(T_BIN, (u32)(BOUNCE_BUF + 0x400), n, TRB_NORMAL);
        start_trb(EP_BIN, T_BIN, 1);
        bin_busy = 1;
    }
}

static void dwc_init(void){
    u32 i, gsnpsid;

    /* 1. GCC clocks + release USB30_PRIM & QUSB2PHY resets */
    GCCR(0x8C008) |= 1u;   /* usb3_prim_clkref */
    GCCR(0x8201C) |= 1u;   /* aggre_usb3_prim_axi */
    GCCR(0xF00C) |= 1u;    /* usb30_prim_master */
    GCCR(0xF010) |= 1u;    /* usb30_prim_sleep */
    GCCR(0xF014) |= 1u;    /* usb30_prim_mock_utmi */
    GCCR(0xF000) = 0u;     /* GCC_USB30_PRIM_BCR deassert reset */
    GCCR(0x12000) = 0u;    /* GCC_QUSB2PHY_PRIM_BCR deassert reset */
    for (i = 0; i < 100000u; i++) __asm__ volatile("nop");
    fb_bar(700, 2, 0xffffffffu);

    /* 2. QUSB2 PHY powerup (qusb2_v2) */
    QPHYR(0x210) = 0x23u;
    for (i = 0; i < 3000u; i++) __asm__ volatile("nop");
    { static const u32 tbl[][2] = {
        {0x00,0x03},{0x0c,0x7c},{0x10,0x80},{0x14,0x0a},{0x1c,0x19},
        {0x194,0x40},{0x198,0x20},{0x214,0x21},{0x220,0x00},{0x224,0x58},
        {0x240,0x30},{0x244,0x29},{0x248,0xca},{0x24c,0x04},{0x250,0x03},{0x23c,0x00} };
      for (u32 k = 0; k < 16; k++) QPHYR(tbl[k][0]) = tbl[k][1]; }
    for (i = 0; i < 5000u; i++) __asm__ volatile("nop");
    QPHYR(0x210) = 0x22u;
    udelay(150);
    for (i = 0; i < 200000u; i++) {
        u32 st = QPHYR(0x1A0);
        if (st & 1u) break;  /* CORE_READY_STATUS */
    }
    dbg_put(7, QPHYR(0x1A0));
    fb_bar(760, 3, 0xffffffffu);

    /* 3. DWC3 core init */
    /* stop run_stop first */
    REG(DCTL) = REG(DCTL) & ~DCTL_RUN_STOP;
    udelay(5000);

    /* core soft reset via DCTL.CSFTRST */
    REG(DCTL) = REG(DCTL) | DCTL_CSFTRST;
    for (i = 0; i < 1000000u; i++) {
        if (!(REG(DCTL) & DCTL_CSFTRST)) break;
        udelay(1);
    }

    gsnpsid = REG(GSNPSID);
    dbg_put(8, gsnpsid);
    /* device mode (PRTCAPDIR=2), disable clock gating */
    REG(GCTL) = (REG(GCTL) & ~0x3000u) | (2u << 12) | BIT(0);

    /* USB2 PHY cfg: 8-bit UTMI, USBTRDTIM=9, no suspend, no LPM */
    REG(GUSB2PHYCFG) = (REG(GUSB2PHYCFG) & ~(BIT(6) | BIT(8) | BIT(3) | (0xfu << 10))) | (9u << 10);
    /* USB3 pipe: clear SUSPHY, disable RX.Detect in P3 to discourage SS */
    REG(GUSB3PIPECTL) = (REG(GUSB3PIPECTL) & ~(BIT(17))) | BIT(28);

    /* DCFG: HighSpeed(0), addr 0, disable LPM cap */
    REG(DCFG) = (REG(DCFG) & ~(7u | (0x7fu << 3) | BIT(22))) | 0u;

    /* event ring */
    REG(GEVNTADRLO) = RING_BASE;
    REG(GEVNTADRHI) = 0;
    REG(GEVNTSIZ) = 0x80000000u | 4096u;  /* INTMASK set, size 4096 */
    { u32 c = REG(GEVNTCOUNT); REG(GEVNTCOUNT) = (c & 0xFFFCu); }
    REG(DEVTEN) = 0x0Fu;

    /* initial EP0 config + start transfer */
    ep_cmd(EP0_OUT, 0x09 | (0u << 16), 0, 0, 0);  /* DEPSTARTCFG resource 0 */
    REG(DALEPENA) = 0;
    set_cfg_dep(EP0_OUT, 0, 64, 0);
    set_cfg_dep(EP0_IN,  0, 64, 1);
    ep0_out_start();

    fb_bar(820, 5, 0xffffffffu);

    /* pull-up enable -> enumerate */
    REG(DCTL) = REG(DCTL) | DCTL_RUN_STOP;
    dsb();
    fb_bar(880, 6, 0xffffffffu);
}

void main(void){
    /* clear debug area */
    for (u32 i = 0; i < 64; i++) *(volatile u32 *)(DBG_BASE + i * 4u) = 0;
    *(volatile u32 *)(DBG_BASE + 4 * 4u) = 0x12345678u; /* marker */
    dwc_init();
    u32 tick = 0;
    for (;;) {
        service();
        bulk_poll();
        if (++tick > 2000000u) { tick = 0; bin_busy = 0; bout_armed = 0; started[EP_BIN] = 0; started[EP_BOUT] = 0;
            fb_bar(940, 8, 0xff00ff00u); }
    }
}

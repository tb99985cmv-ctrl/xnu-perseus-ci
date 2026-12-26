typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;
typedef unsigned long long u64;

#define RING_BASE   0x86000000u
#define TRB_AREA    0x86001000u
#define SETUP_BUF   0x86002000u
#define LINE_BUF    0x86002200u
#define RX_BUF      0x86002400u
#define BOUNCE_BUF  0x86004000u
#define DBG_BASE    0x86006000u
#define FB_BASE     0x9d400000u

#define DWBASE      0x0A600000u
#define REG(o)      (*(volatile u32 *)(DWBASE + (o)))
#define GCTL        0xC110
#define GSNPSID     0xC120
#define GUSB2PHYCFG 0xC200
#define GUSB3PIPECTL 0xC2C0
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

static inline u32 BIT(u32 n){ return 1u << n; }
#define DCTL_RUN_STOP BIT(31)
#define DCTL_CSFTRST  BIT(30)

#define GCC_BASE    0x00100000u
#define QPHY_BASE   0x088E2000u
#define GCCR(o)     (*(volatile u32 *)(GCC_BASE + (o)))
#define QPHYR(o)    (*(volatile u32 *)(QPHY_BASE + (o)))

#define TRB_HWO   BIT(0)
#define TRB_LST   BIT(1)
#define TRB_ISP_IMI BIT(10)
#define TRB_IOC   BIT(11)
#define TRB_NORMAL    (1u << 4)
#define TRB_CSETUP    (2u << 4)
#define TRB_CSTAT2    (3u << 4)
#define TRB_CSTAT3    (4u << 4)
#define TRB_CDATA     (5u << 4)

struct trb { u32 bpl, bph, size, ctrl; };

#define EP0_OUT 0
#define EP0_IN  1
#define EP_BOUT 2
#define EP_BIN  3
#define EP_NIN  5

static struct trb * const T_EP0OUT = (struct trb *)(TRB_AREA + 0x00);
static struct trb * const T_EP0IN  = (struct trb *)(TRB_AREA + 0x40);
static struct trb * const T_BOUT   = (struct trb *)(TRB_AREA + 0x80);
static struct trb * const T_BIN    = (struct trb *)(TRB_AREA + 0xC0);

static volatile u32 started[16];
static u32 rsc[16];

static void dsb(void){ __asm__ volatile("dsb sy" ::: "memory"); }
static void dmb(void){ __asm__ volatile("dmb sy" ::: "memory"); }
static void udelay(u32 us){
    volatile u32 n = us * 25u;
    while (n--) __asm__ volatile("nop");
}
static void fb_bar(u32 idx, u32 color){
    u32 row = 180u + idx * 56u;
    volatile u32 *fb = (volatile u32 *)(FB_BASE + (u64)row * 4320u);
    for (u32 y = 0; y < 36; y++) {
        for (u32 x = 40; x < 640; x++) fb[x] = color;
        fb += 1080;
    }
}
static void dbg_put(u32 idx, u32 v){ *(volatile u32 *)(DBG_BASE + idx * 4u) = v; }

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
    7, 5, 0x82, 0x03, 16, 0, 15,
    9, 4, 1, 0, 2, 0x0a, 0x00, 0x00, 0,
    7, 5, 0x01, 0x02, 0x00, 0x02, 0,
    7, 5, 0x81, 0x02, 0x00, 0x02, 0
};
static const u8 str_lang[4] = { 4, 3, 0x09, 0x04 };
static u8 sbuf[128];
static const char *s_manu = "Doubao";
static const char *s_prod = "MIX3-CDC";
static const char *s_ser  = "PERSEUS001";
static u8 line_coding[7] = { 0x00, 0xC2, 0x01, 0x00, 0x00, 0x00, 0x08 };

static volatile u32 ep0_state = 0;
static volatile u32 status_queued = 0;
static volatile u32 status_phys = EP0_IN;
static volatile u32 three_stage = 0;
static int configured = 0;
static u32 ev_total = 0, setup_count = 0;
static u32 last_rx_len = 0;

static u32 ep_cmd(u32 phys, u32 cmd, u32 p0, u32 p1, u32 p2){
    REG(DEPCMDPAR2(phys)) = p2;
    REG(DEPCMDPAR1(phys)) = p1;
    REG(DEPCMDPAR0(phys)) = p0;
    dsb();
    REG(DEPCMD(phys)) = cmd | BIT(10);
    dsb();
    u32 guard = 200000u;
    while (guard--) {
        u32 v = REG(DEPCMD(phys));
        if (!(v & BIT(10))) return v;
    }
    return REG(DEPCMD(phys));
}

static void set_cfg_dep(u32 phys, u32 type, u32 mps){
    u32 p0 = (type << 1) | ((mps & 0x7ffu) << 3);
    u32 p1 = (phys & 0x1fu) << 25;
    if (phys <= 1) {
        p1 |= BIT(8) | BIT(10);
    } else {
        p1 |= BIT(9);
        if (type == 3) p1 |= (15u << 16);
    }
    if (phys & 1) p0 |= (((phys >> 1) & 0x1fu) << 17);
    ep_cmd(phys, 0x01, p0, p1, 0);
    ep_cmd(phys, 0x02, 1, 0, 0);
    REG(DALEPENA) = REG(DALEPENA) | (1u << phys);
    dsb();
}

static void start_trb(u32 phys, struct trb *t){
    if (started[phys]) return;
    u32 p0 = (u32)((u64)t >> 32);
    u32 p1 = (u32)(u64)t;
    u32 r = ep_cmd(phys, 0x06, p0, p1, 0);
    rsc[phys] = (r >> 16) & 0x7f;
    if (((r >> 12) & 0xFu) == 0) {
        started[phys] = 1;
    }
    dbg_put(20 + phys, r);
}

static void trb_fill(struct trb *t, u32 addr, u32 len, u32 type){
    t->bpl = addr;
    t->bph = 0;
    t->size = len;
    t->ctrl = type | TRB_HWO | TRB_ISP_IMI | TRB_IOC | TRB_LST;
    dsb();
}

static void ep0_out_start(void){
    if (started[EP0_OUT]) return;
    trb_fill(T_EP0OUT, SETUP_BUF, 8, TRB_CSETUP);
    start_trb(EP0_OUT, T_EP0OUT);
}

static void goto_setup(void){
    ep0_state = 0;
    status_queued = 0;
    ep0_out_start();
}

static void queue_status(void){
    if (status_queued) return;
    u32 type = three_stage ? TRB_CSTAT3 : TRB_CSTAT2;
    trb_fill((status_phys == EP0_IN) ? T_EP0IN : T_EP0OUT, SETUP_BUF, 0, type);
    ep0_state = 3;
    status_queued = 1;
    start_trb(status_phys, (status_phys == EP0_IN) ? T_EP0IN : T_EP0OUT);
}

static void do_data_in(u32 buf_addr, u32 len){
    if (len > 4096u) len = 4096u;
    trb_fill(T_EP0IN, buf_addr, len, TRB_CDATA);
    ep0_state = 1;
    start_trb(EP0_IN, T_EP0IN);
}

static void do_data_out(u32 len){
    if (len > 64u) len = 64u;
    trb_fill(T_EP0OUT, LINE_BUF, len, TRB_CDATA);
    ep0_state = 2;
    start_trb(EP0_OUT, T_EP0OUT);
}

static void stall_ep0(void){
    ep_cmd(EP0_OUT, 0x04, 0, 0, 0);
    ep_cmd(EP0_IN, 0x04, 0, 0, 0);
}

static u32 make_str(const char *s){
    u32 n = 0; while (s[n]) n++;
    u32 total = 2 + n * 2;
    sbuf[0] = (u8)total; sbuf[1] = 3;
    for (u32 i = 0; i < n; i++) { sbuf[2 + i * 2] = (u8)s[i]; sbuf[3 + i * 2] = 0; }
    return total;
}

static void config_data_eps(void){
    ep_cmd(EP0_OUT, 0x09 | (2u << 16), 0, 0, 0);
    set_cfg_dep(EP_BOUT, 2, 512);
    set_cfg_dep(EP_BIN,  2, 512);
    set_cfg_dep(EP_NIN,  3, 16);
    configured = 1;
}

static void handle_setup(void){
    volatile u8 *b = (volatile u8 *)SETUP_BUF;
    u32 bm = b[0], req = b[1];
    u32 wValue = b[2] | (b[3] << 8);
    u32 wLength = b[6] | (b[7] << 8);
    setup_count++;
    dbg_put(1, bm | (req << 8) | (wLength << 16));
    dbg_put(2, setup_count);
    three_stage = (wLength != 0);
    status_queued = 0;

    if (wLength == 0) {
        status_phys = EP0_IN;
    } else if (bm & 0x80) {
        status_phys = EP0_OUT;
    } else {
        status_phys = EP0_IN;
    }

    if ((bm & 0x60) == 0x20) {
        if (req == 0x20 && wLength) { do_data_out(wLength); return; }
        if (req == 0x21 && (bm & 0x80)) {
            for (u32 i = 0; i < 7; i++) *(volatile u8 *)(BOUNCE_BUF + i) = line_coding[i];
            do_data_in(BOUNCE_BUF, wLength < 7 ? wLength : 7);
            return;
        }
        if (wLength && (bm & 0x80)) {
            for (u32 i = 0; i < wLength && i < 4096; i++) *(volatile u8 *)(BOUNCE_BUF + i) = 0;
            do_data_in(BOUNCE_BUF, wLength < 4096 ? wLength : 4096);
            return;
        }
        queue_status();
        return;
    }

    if (req == 6 && (bm & 0x80)) {
        u32 dtype = wValue >> 8, idx = wValue & 0xff;
        u32 len = 0;
        volatile u8 *d = (volatile u8 *)BOUNCE_BUF;
        if (dtype == 1) { for (u32 i = 0; i < 18; i++) d[i] = dev_desc[i]; len = 18; }
        else if (dtype == 2) { for (u32 i = 0; i < (u32)sizeof(cfg_desc); i++) d[i] = cfg_desc[i]; len = sizeof(cfg_desc); }
        else if (dtype == 0x0f) {
            const u8 bos[5] = {5,0x0f,5,0,0};
            for (u32 i = 0; i < 5; i++) d[i] = bos[i];
            len = 5;
        } else if (dtype == 3) {
            if (idx == 0) { for (u32 i = 0; i < 4; i++) d[i] = str_lang[i]; len = 4; }
            else {
                const char *s = (idx == 1) ? s_manu : (idx == 2) ? s_prod : s_ser;
                u32 n = make_str(s);
                for (u32 i = 0; i < n; i++) d[i] = sbuf[i];
                len = n;
            }
        } else {
            stall_ep0();
            goto_setup();
            return;
        }
        if (len > wLength) len = wLength;
        do_data_in(BOUNCE_BUF, len);
        return;
    }

    if ((bm & 0x60) == 0) {
        if (req == 5) {
            u32 v = wValue & 0x7fu;
            u32 d = REG(DCFG);
            REG(DCFG) = (d & ~(0x7fu << 3)) | (v << 3);
            queue_status();
            return;
        }
        if (req == 9) {
            if (wValue == 1) { config_data_eps(); fb_bar(7, 0xffff00ffu); }
            else configured = 0;
            queue_status();
            return;
        }
        if (req == 1) {
            if (wValue == 0) {
                u32 p = ((b[5] & 0x0fu) << 1) | ((b[4] & 0x80) ? 1 : 0);
                if (p >= 2 && p < 16) ep_cmd(p, 0x05, 0, 0, 0);
            }
            queue_status();
            return;
        }
    }
    if (wLength && (bm & 0x80)) {
        for (u32 i = 0; i < wLength && i < 4096; i++) *(volatile u8 *)(BOUNCE_BUF + i) = 0;
        do_data_in(BOUNCE_BUF, wLength < 4096 ? wLength : 4096);
        return;
    }
    queue_status();
}

static void ep0_event(u32 epn, u32 evt, u32 status){
    if (evt == 0x01) {
        started[epn] = 0;
        if (epn == EP0_OUT) {
            if (ep0_state == 0) {
                handle_setup();
            } else if (ep0_state == 2) {
                for (u32 i = 0; i < 7; i++) line_coding[i] = *(volatile u8 *)(LINE_BUF + i);
                queue_status();
            } else if (ep0_state == 3 && status_phys == EP0_OUT) {
                goto_setup();
            }
        } else if (epn == EP0_IN) {
            if (ep0_state == 1) {
                queue_status();
            } else if (ep0_state == 3 && status_phys == EP0_IN) {
                goto_setup();
            }
        }
        return;
    }
    if (evt == 0x03) {
        u32 ph = status & 3u;
        dbg_put(4, ph | (status << 8));
        if (ph == 2u) {
            if (!status_queued && ep0_state != 0) queue_status();
        } else if (ph == 0u) {
            if (ep0_state == 0) ep0_out_start();
        }
        return;
    }
}

static void ep_reset_all(void){
    REG(DALEPENA) = 0;
    for (u32 p = 0; p < 16; p++) started[p] = 0;
    configured = 0; ep0_state = 0; status_queued = 0;
}

static void bus_reset(void){
    ep_reset_all();
    u32 sp = REG(DSTS) & 7u;
    u32 mps = (sp == 4u || sp == 5u) ? 512u : 64u;
    REG(DCFG) = (REG(DCFG) & ~(0x7fu << 3));
    REG(DCFG) = (REG(DCFG) & ~7u);
    set_cfg_dep(EP0_OUT, 0, mps);
    set_cfg_dep(EP0_IN,  0, mps);
    ep0_state = 0; status_queued = 0;
    ep0_out_start();
    fb_bar(5, 0xffffffffu);
    dbg_put(5, 0xBEEF0000u | sp);
}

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
            u32 dtype = (raw >> 1) & 0x7Fu;
            dbg_put(3, raw);
            if (dtype == 1u) bus_reset();
            else if (dtype == 0u) { ep_reset_all(); dbg_put(6, 0xD15C0u); }
            else if (dtype == 2u) {
                if (!started[0]) { ep0_state = 0; ep0_out_start(); }
                fb_bar(4, 0x0000ffffu);
                dbg_put(6, 0xC0D0u | ((REG(DSTS) & 7u) << 16));
            }
        } else {
            u32 epn = (raw >> 1) & 0x1Fu;
            u32 evt = (raw >> 6) & 0xFu;
            u32 status = (raw >> 12) & 0xFu;
            dbg_put(8, (epn << 8) | (evt << 16) | status);
            if (epn < 2) ep0_event(epn, evt, status);
            else {
                if (evt == 0x01) {
                    started[epn] = 0;
                    if (epn == EP_BOUT) {
                        u32 rem = T_BOUT->size & 0x00ffffffu;
                        u32 got = rem <= 512u ? (512u - rem) : 0u;
                        if (got > 0) {
                            volatile u8 *eb = (volatile u8 *)(BOUNCE_BUF + 0x2000);
                            for (u32 i = 0; i < got; i++) eb[i] = *(volatile u8 *)(RX_BUF + i);
                            last_rx_len = got;
                        }
                    }
                } else if (evt == 0x03) {
                    started[epn] = 0;
                }
            }
        }
    }
    REG(GEVNTCOUNT) = cnt;
    dmb();
}

static u32 tx_count = 0;
static void bulk_poll(void){
    if (!configured) return;
    if (!started[EP_BOUT]) {
        trb_fill(T_BOUT, RX_BUF, 512, TRB_NORMAL);
        start_trb(EP_BOUT, T_BOUT);
    }
    static u32 div = 0;
    div++;
    if (!started[EP_BIN] && (div > 300000u || last_rx_len)) {
        div = 0;
        u32 n = 0;
        volatile u8 *d = (volatile u8 *)(BOUNCE_BUF + 0x1000);
        if (last_rx_len) {
            for (u32 i = 0; i < last_rx_len; i++) d[i] = *(volatile u8 *)(BOUNCE_BUF + 0x2000 + i);
            n = last_rx_len;
            last_rx_len = 0;
        } else {
            const char *msg = "UNIXNU-CDC-ACM ALIVE\r\n";
            while (msg[n]) { d[n] = (u8)msg[n]; n++; }
            tx_count++;
        }
        trb_fill(T_BIN, (u32)(BOUNCE_BUF + 0x1000), n, TRB_NORMAL);
        start_trb(EP_BIN, T_BIN);
    }
}

static void dwc_init(void){
    u32 i;
    GCCR(0x8C008) |= 1u;
    GCCR(0x8201C) |= 1u;
    GCCR(0xF00C) |= 1u;
    GCCR(0xF010) |= 1u;
    GCCR(0xF014) |= 1u;
    GCCR(0xF000) = 0u;
    GCCR(0x12000) = 0u;
    for (i = 0; i < 200000u; i++) __asm__ volatile("nop");
    fb_bar(1, 0xffff8000u);

    QPHYR(0x210) |= 0x23u;
    for (i = 0; i < 3000u; i++) __asm__ volatile("nop");
    static const u32 tbl[][2] = {
        {0x04,0x03},{0x18c,0x7c},{0x2c,0x80},{0x184,0x0a},{0xb4,0x19},
        {0x194,0x40},{0x198,0x20},{0x214,0x21},{0x220,0x00},{0x224,0x58},
        {0x240,0x30},{0x244,0x29},{0x248,0xca},{0x24c,0x04},{0x250,0x03},{0x23c,0x00}
    };
    for (u32 k = 0; k < 16; k++) QPHYR(tbl[k][0]) = tbl[k][1];
    for (i = 0; i < 5000u; i++) __asm__ volatile("nop");
    QPHYR(0x210) &= ~1u;
    udelay(200);
    u32 pstat = 0;
    for (i = 0; i < 1000000u; i++) {
        pstat = QPHYR(0x1A0);
        if (pstat & 1u) break;
    }
    dbg_put(7, pstat);
    fb_bar(2, 0xffff0000u);

    REG(DCTL) = REG(DCTL) & ~DCTL_RUN_STOP;
    udelay(2000);
    REG(DCTL) = REG(DCTL) | DCTL_CSFTRST;
    for (i = 0; i < 5000000u; i++) {
        if (!(REG(DCTL) & DCTL_CSFTRST)) break;
        udelay(1);
    }
    fb_bar(3, 0xffffff00u);

    dbg_put(8, REG(GSNPSID));
    REG(GCTL) = (REG(GCTL) & ~(0x3u << 20));
    REG(GCTL) = (REG(GCTL) & ~0x3000u) | (2u << 12) | BIT(0);
    REG(GUSB2PHYCFG) = (REG(GUSB2PHYCFG) & ~(BIT(6) | BIT(8) | BIT(3) | (0xfu << 10))) | (9u << 10);
    REG(GUSB3PIPECTL) = (REG(GUSB3PIPECTL) & ~BIT(17)) | BIT(28);

    REG(DCFG) = (REG(DCFG) & ~(7u | (0x7fu << 3) | BIT(22)));

    REG(GEVNTADRLO) = RING_BASE;
    REG(GEVNTADRHI) = 0;
    REG(GEVNTSIZ) = 0x80000000u | 4096u;
    { u32 c = REG(GEVNTCOUNT); REG(GEVNTCOUNT) = (c & 0xFFFCu); }
    REG(DEVTEN) = 0x07u;

    ep_cmd(EP0_OUT, 0x09 | (0u << 16), 0, 0, 0);
    REG(DALEPENA) = 0;
    set_cfg_dep(EP0_OUT, 0, 64);
    set_cfg_dep(EP0_IN,  0, 64);
    ep0_state = 0;
    ep0_out_start();

    REG(DCTL) = REG(DCTL) | DCTL_RUN_STOP;
    dsb();
    fb_bar(6, 0xff00ffffu);
}

void main(void){
    fb_bar(0, 0xff0000ffu);
    for (u32 i = 0; i < 64; i++) *(volatile u32 *)(DBG_BASE + i * 4u) = 0;
    *(volatile u32 *)(DBG_BASE + 4 * 4u) = 0x12345678u;
    dwc_init();
    for (;;) {
        service();
        bulk_poll();
    }
}

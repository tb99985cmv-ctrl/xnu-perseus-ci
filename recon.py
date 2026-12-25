import hashlib, os, struct, subprocess, traceback, time, json
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor

BASE = 0xfffffff007004000
URLS = {
    'kqud_template.macho': 'https://aka.doubaocdn.com/s/vE5wPooYej',
    'boot-stage276.img': 'https://aka.doubaocdn.com/s/tXzYhAu8vO',
    'TianoCompress': 'https://aka.doubaocdn.com/s/KzATVb4Qme',
    'tlbi9_sigs.json': 'https://aka.doubaocdn.com/s/fuAz4roJc1',
}

out = []
def log(s=''):
    s = str(s)
    out.append(s)
    print(s, flush=True)

def run(cmd, tmo=120):
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=tmo)
    return p.returncode, p.stdout, p.stderr

def remote_size(url):
    run(['bash', '-c', 'curl -sSL --max-time 30 -r 0-0 -D hdr.txt -o /dev/null "' + url + '"'], 60)
    if os.path.exists('hdr.txt'):
        for line in Path('hdr.txt').read_text(errors='replace').splitlines():
            if line.lower().startswith('content-range:'):
                part = line.split('/')[-1].strip()
                if part.isdigit():
                    return int(part)
    return None

def download(name, url, workers=10):
    size = remote_size(url)
    log(f'[dl] {name} remote_size={size}')
    if not size:
        rc, so, se = run(['curl', '-fL', '--max-time', '300', '-o', name, url], 320)
        log(f'[dl] {name} single rc={rc} size={os.path.getsize(name) if os.path.exists(name) else -1} err={se[-200:]}')
        return os.path.exists(name)
    ch = (size + workers - 1)//workers
    tasks = [(i, i*ch, min(size-1, (i+1)*ch-1), f'{name}.p{i}') for i in range(workers) if i*ch <= size-1]
    t0 = time.time()
    def fetch(t):
        i, a, b, p = t
        for _ in range(6):
            rc, so, se = run(['curl', '-sSL', '--max-time', '300', '-r', f'{a}-{b}', '-o', p, url], 320)
            if rc == 0 and os.path.exists(p) and os.path.getsize(p) == b-a+1:
                return True
            time.sleep(3)
        return False
    with ThreadPoolExecutor(max_workers=workers) as ex:
        res = list(ex.map(fetch, tasks))
    if all(res):
        with open(name, 'wb') as f:
            for t in tasks:
                f.write(Path(t[3]).read_bytes())
        for t in tasks:
            os.remove(t[3])
        dt = time.time()-t0
        sz = os.path.getsize(name)
        log(f'[dl] {name} ok size={sz} in {dt:.1f}s = {sz/dt/1048576:.2f} MB/s')
        return sz == size
    log(f'[dl] {name} FAILED parts={res}')
    return False

def md5(p):
    return hashlib.md5(Path(p).read_bytes()).hexdigest()

def parse_macho(buf):
    magic = struct.unpack_from('<I', buf, 0)[0]
    ncmds = struct.unpack_from('<I', buf, 16)[0]
    sizeofcmds = struct.unpack_from('<I', buf, 20)[0]
    log(f'header magic={magic:#x} ncmds={ncmds} sizeofcmds={sizeofcmds:#x} filesize={len(buf)}')
    end_lc = min(32 + sizeofcmds, len(buf))
    off = 32
    segs, secs, symtab, lcs, i = [], [], None, [], 0
    while i < ncmds and off + 8 <= end_lc:
        cmd, csz = struct.unpack_from('<II', buf, off)
        if csz < 8:
            log(f'BAD cmdsize {csz} at {off}')
            break
        lcs.append(hex(cmd))
        if cmd == 0x19 and off + 72 <= len(buf):
            name = buf[off+8:off+24].rstrip(b'\0').decode(errors='replace')
            vmaddr, vmsize, fo, fs = struct.unpack_from('<4Q', buf, off+24)
            maxprot, initprot, nsects, flags = struct.unpack_from('<4I', buf, off+40)
            segs.append(dict(name=name, va=vmaddr, vsz=vmsize, fo=fo, fs=fs, maxprot=maxprot, prot=initprot, nsects=nsects, csz=csz))
            maxs = (csz - 72)//80
            if nsects > maxs:
                log(f'WARN {name} nsects={nsects} > capacity {maxs}, clamping')
            for k in range(min(nsects, maxs)):
                so = off + 72 + k*80
                if so + 80 > len(buf):
                    break
                sn = buf[so:so+16].rstrip(b'\0').decode(errors='replace')
                sa, ss = struct.unpack_from('<QQ', buf, so+32)
                pos = struct.unpack_from('<I', buf, so+48)[0]
                secs.append(dict(name=sn, seg=name, addr=sa, size=ss, off=pos))
        elif cmd == 0x2 and off + 24 <= len(buf):
            symtab = struct.unpack_from('<4I', buf, off+8)
        off += csz
        i += 1
    log(f'load commands parsed={i} cmds={sorted(set(lcs))}')
    syms = {}
    if symtab:
        symoff, nsyms, stroff, strsize = symtab
        log(f'LC_SYMTAB symoff={symoff} nsyms={nsyms} stroff={stroff} strsize={strsize}')
        if symoff + nsyms*16 <= len(buf) and stroff + strsize <= len(buf):
            for k in range(nsyms):
                strx, typ, sect, desc, val = struct.unpack_from('<IBBHQ', buf, symoff + k*16)
                if strx < strsize and (typ & 0x0e) == 0x0e and val:
                    e = buf.find(b'\0', stroff + strx)
                    nm = buf[stroff+strx:e].decode(errors='replace')
                    syms[nm] = val
            log(f'symbols extracted={len(syms)}')
    syms_sorted = sorted(syms.items(), key=lambda kv: kv[1])
    return segs, secs, syms, syms_sorted

def main():
    t_ok = download('TianoCompress', URLS['TianoCompress'], 2)
    s_ok = download('tlbi9_sigs.json', URLS['tlbi9_sigs.json'], 1)
    b_ok = download('boot-stage276.img', URLS['boot-stage276.img'], 10)
    k_ok = download('kqud_template.macho', URLS['kqud_template.macho'], 10)
    if t_ok:
        os.chmod('TianoCompress', 0o755)

    if b_ok:
        log('boot276 md5 = ' + md5('boot-stage276.img') + ' (expect 4505d1be1c6e2ca9a4b8acd6702f98a8)')
        img = Path('boot-stage276.img').read_bytes()
        hdr = struct.unpack_from('<10I', img, 8)
        log('v0 hdr ks,kaddr,rs,raddr,ss,saddr,tags,pg,hver,osv = ' + ' '.join(hex(x) for x in hdr))
        ks, pg, rs = hdr[0], hdr[7], hdr[2]
        ro = pg + ((ks + pg - 1)//pg)*pg
        pos = img.find(b'UNXNFAT1', max(0, ro - pg*4), min(len(img), ro + pg*64))
        if pos < 0:
            pos = img.find(b'UNXNFAT1')
        log(f'ramdisk ro={ro:#x} UNXNFAT1 at {pos:#x} rs_hdr={rs:#x}')
        if pos >= 0 and t_ok:
            magic, fsize, chsize, count = struct.unpack('<8sQII', img[pos:pos+24])
            log(f'UNXNFAT1 size={fsize} chunk={chsize} count={count}')
            entries = [struct.unpack('<II', img[pos+24+i*8:pos+32+i*8]) for i in range(count)]
            fat = bytearray()
            for idx, (co, cl) in enumerate(entries):
                Path('tc_in.bin').write_bytes(img[pos+co:pos+co+cl])
                if os.path.exists('tc_out.bin'):
                    os.remove('tc_out.bin')
                rc, so, se = run(['./TianoCompress', '-d', '--uefi', '-q', '-o', 'tc_out.bin', 'tc_in.bin'], 60)
                if rc != 0 or not os.path.exists('tc_out.bin'):
                    log(f'chunk {idx} decompress FAILED rc={rc} {se[-200:]}')
                    fat = None
                    break
                fat.extend(Path('tc_out.bin').read_bytes())
                log(f'chunk {idx} ok len={len(Path("tc_out.bin").read_bytes())} expected={min(chsize, fsize - idx*chsize)}')
            if fat is not None:
                Path('fat.img').write_bytes(bytes(fat[:fsize]))
                log(f'fat.img written len={len(fat[:fsize])}')
                rc, so, se = run(['mcopy', '-o', '-i', 'fat.img', '::/EFI/UniXNU/Payloads/kernel.macho', 'extracted276.macho'], 120)
                log(f'extract kernel rc={rc} {se[-300:]}')
                if os.path.exists('extracted276.macho'):
                    log(f'kernel276 size={os.path.getsize("extracted276.macho")} sha256={hashlib.sha256(Path("extracted276.macho").read_bytes()).hexdigest()}')
                rc, so, se = run(['mtype', '-i', 'fat.img', '::/EFI/UniXNU/unixnu.toml'], 60)
                log('toml:\n' + so + se)

    path = 'kqud_template.macho' if k_ok else ('extracted276.macho' if os.path.exists('extracted276.macho') else None)
    if path:
        log(f'ANALYZING {path} size={os.path.getsize(path)}')
        buf = Path(path).read_bytes()
        segs, secs, syms, syms_sorted = parse_macho(buf)
        for s in segs:
            log(f"SEG {s['name']}: va={s['va']:#x} vsz={s['vsz']:#x} fo={s['fo']:#x} fs={s['fs']:#x} va-fo={s['va']-s['fo']:#x} prot={s['prot']}")
        for s in secs:
            log(f"  SEC {s['seg']}.{s['name']} addr={s['addr']:#x} size={s['size']:#x} off={s['off']}")

        def va_to_off(va):
            for s in segs:
                if s['va'] <= va < s['va'] + s['vsz']:
                    rel = va - s['va']
                    if rel < s['fs']:
                        return s['fo'] + rel
            return None

        for nm in ['_vm_page_init', '_pmap_startup', '_arm_vm_init', '_arm_init', '_panic', 'panic', '_pmap_next_page', '_pmap_map_bd', '_lck_mtx_assert']:
            if nm in syms:
                log(f'SYM {nm} va={syms[nm]:#x} off={syms[nm]-BASE:#x} fo={va_to_off(syms[nm])}')

        from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
        md = Cs(CS_ARCH_ARM64, CS_MODE_ARM); md.detail = False
        dis = []
        def dlog(s):
            dis.append(str(s))
        def dis_range(va0, size, title):
            fo = va_to_off(va0)
            dlog(f'=== {title} va={va0:#x} off={va0-BASE:#x} fo={fo} size={size:#x} ===')
            if fo is None:
                dlog('  <unmapped>'); return
            code = buf[fo:fo+size]
            for ins in md.disasm(code, va0):
                k = ins.address - va0
                w = struct.unpack('<I', code[k:k+4])[0]
                dlog(f'  {ins.address:#x} (+{ins.address-BASE:#x}) {w:08x}  {ins.mnemonic} {ins.op_str}')
        def dis_sym(nm, maxsz=0x4000):
            if nm not in syms:
                dlog(f'=== MISSING {nm} ==='); return
            va = syms[nm]
            nxt = [v for k2, v in syms_sorted if v > va]
            size = min((min(nxt) - va) if nxt else maxsz, maxsz)
            if size <= 0:
                size = maxsz
            dis_range(va, size, nm)
        for nm in ['_vm_page_init', '_pmap_startup']:
            dis_sym(nm, 0x6000)
        for off in [0x4adf200, 0x4adf300, 0x4adf500, 0x4adfb80, 0x4b66ec0]:
            dis_range(BASE + off, 0x180, f'probe-offset {off:#x}')
        Path('disasm.txt').write_text('\n'.join(dis))
        log(f'disasm lines={len(dis)}')

        te = next((s for s in segs if s['name'] == '__TEXT_EXEC'), None)
        if te:
            cbv, cbf, cbs = te['va'], te['fo'], te['fs']
            words = struct.unpack_from('<%dI' % (cbs//4), buf, cbf)
            def bt(i, w):
                va = cbv + i*4
                if (w & 0x7c000000) == 0x14000000:
                    im = w & 0x3ffffff
                    if im & 0x2000000:
                        im -= 0x4000000
                    return va + (im << 2)
                if (w & 0x7e000000) in (0x34000000, 0x36000000) or (w & 0xff000010) == 0x54000000:
                    if (w & 0x7e000000) == 0x36000000:
                        im = (w >> 5) & 0x3fff
                        if im & 0x2000:
                            im -= 0x4000
                    else:
                        im = (w >> 5) & 0x7ffff
                        if im & 0x40000:
                            im -= 0x80000
                    return va + (im << 2)
                return None
            log('=== BRK SCAN ===')
            cnt = 0
            for j in range(len(words)):
                w = words[j]
                if (w & 0xffe00000) == 0xd4200000:
                    va = cbv + j*4
                    xr = []
                    for k2 in range(max(0, j-64), min(len(words), j+64)):
                        t = bt(k2, words[k2])
                        if t is not None and va - 32 <= t <= va and k2 != j:
                            xr.append(hex(cbv + k2*4 - BASE) + ':' + f'{words[k2]:08x}')
                    log(f'BRK off={va-BASE:#x} imm={(w>>5)&0xffff:#x} xrefs={xr[:6]}')
                    cnt += 1
            log(f'total brk={cnt}')
            log('=== CAVES ===')
            for s in segs:
                if s['prot'] & 4:
                    data = buf[s['fo']:s['fo']+s['fs']]
                    best, i = [], 0
                    while i < len(data):
                        if data[i] == 0:
                            k2 = i+1
                            while k2 < len(data) and data[k2] == 0:
                                k2 += 1
                            if k2-i >= 8192:
                                best.append((k2-i, s['va']+i, s['fo']+i))
                            i = k2
                        else:
                            i += 1
                    best.sort(reverse=True)
                    log(f"{s['name']} vsz-fs={s['vsz']-s['fs']:#x} caves={[(hex(a), hex(b), hex(c)) for a,b,c in best[:6]]}")
                else:
                    log(f"{s['name']} nonexec vsz={s['vsz']:#x} fs={s['fs']:#x} tail={s['vsz']-s['fs']:#x}")

if __name__ == '__main__':
    try:
        main()
    except Exception:
        log('EXCEPTION:\n' + traceback.format_exc())
    Path('recon.txt').write_text('\n'.join(out))
    if not Path('disasm.txt').exists():
        Path('disasm.txt').write_text('(none)')
    subprocess.run(['bash', '-c', 'gh release delete recon-277b -y 2>/dev/null || true; gh release create recon-277b recon.txt disasm.txt --title recon-277b --notes r'], check=False)

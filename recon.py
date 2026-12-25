import hashlib, os, struct, subprocess, json, traceback, time
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor

BASE = 0xfffffff007004000
URLS = {
    'kqud_template.macho': 'https://aka.doubaocdn.com/s/vE5wPooYej',
    'boot-stage276.img': 'https://aka.doubaocdn.com/s/tXzYhAu8vO',
    'TianoCompress': 'https://aka.doubaocdn.com/s/KzATVb4Qme',
    'tlbi9_sigs.json': 'https://aka.doubaocdn.com/s/fuAz4roJc1',
}

status_lines = []
def sstatus(msg):
    line = time.strftime('%H:%M:%S') + ' ' + msg
    status_lines.append(line)
    print('[STATUS]', line, flush=True)
    try:
        Path('STATUS.md').write_text('\n'.join(status_lines) + '\n')
        subprocess.run(['bash', '-c', 'git add STATUS.md && git commit -m "status update" --quiet && (git pull --rebase --quiet || true) && git push --quiet'], check=False, timeout=30)
    except Exception as e:
        print('status push err', e, flush=True)

out = []
def log(s=''):
    s = str(s)
    out.append(s)
    print(s, flush=True)

def run(cmd, **kw):
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=kw.pop('timeout', 120), **kw)
    return p.returncode, p.stdout, p.stderr

def get_remote_size(url):
    rc, so, se = run(['curl', '-sSL', '--max-time', '30', '-r', '0-0', '-o', 'probe.bin', '-w', '%{http_code} %{size_download}', url], timeout=40)
    # also get headers via dump-header
    run(['bash', '-c', f'curl -sSL --max-time 30 -r 0-0 -D hdr.txt -o /dev/null "{url}"'], timeout=40)
    htxt = Path('hdr.txt').read_text(errors='replace') if os.path.exists('hdr.txt') else ''
    for line in htxt.splitlines():
        if line.lower().startswith('content-range:'):
            part = line.split('/')[-1].strip()
            if part.isdigit():
                return int(part)
    return None

def download_parallel(name, url, workers=8):
    size = get_remote_size(url)
    sstatus(f'{name} remote size={size}')
    if not size:
        rc, so, se = run(['curl', '-fL', '--max-time', '120', '--speed-limit', '10240', '--speed-time', '20', '-o', name, url], timeout=140)
        sstatus(f'{name} single dl rc={rc} size={os.path.getsize(name) if os.path.exists(name) else -1}')
        return os.path.exists(name)
    chunk = (size + workers - 1) // workers
    tasks = []
    for i in range(workers):
        a = i * chunk
        b = min(size - 1, (i + 1) * chunk - 1)
        if a > b:
            continue
        tasks.append((i, a, b, f'{name}.part{i}'))
    t0 = time.time()
    def fetch(t):
        i, a, b, p = t
        for attempt in range(3):
            rc, so, se = run(['curl', '-sSL', '--max-time', '240', '--speed-limit', '10240', '--speed-time', '20', '-r', f'{a}-{b}', '-o', p, url], timeout=260)
            if rc == 0 and os.path.exists(p) and os.path.getsize(p) == (b - a + 1):
                return True
        return False
    with ThreadPoolExecutor(max_workers=workers) as ex:
        res = list(ex.map(fetch, tasks))
    ok = all(res) and all(os.path.exists(t[3]) for t in tasks)
    if ok:
        with open(name, 'wb') as outf:
            for t in tasks:
                outf.write(Path(t[3]).read_bytes())
        for t in tasks:
            os.remove(t[3])
        dt = time.time() - t0
        sz = os.path.getsize(name)
        sstatus(f'{name} parallel dl ok size={sz} in {dt:.1f}s ({sz/dt/1048576:.2f} MB/s)')
        return sz == size
    sstatus(f'{name} parallel dl FAILED parts={res}')
    return False

def md5(p):
    return hashlib.md5(Path(p).read_bytes()).hexdigest()

def parse_macho(buf):
    ncmds = struct.unpack_from('<I', buf, 16)[0]
    off = 32
    segs, secs, symtab = [], [], None
    for _ in range(ncmds):
        cmd, csz = struct.unpack_from('<II', buf, off)
        if cmd == 0x19:
            name = buf[off+8:off+24].rstrip(b'\0').decode(errors='replace')
            vmaddr, vmsize, fo, fs = struct.unpack_from('<4Q', buf, off+24)
            maxprot, initprot, nsects, flags = struct.unpack_from('<4I', buf, off+40)
            segs.append(dict(name=name, va=vmaddr, vsz=vmsize, fo=fo, fs=fs, maxprot=maxprot, prot=initprot))
            for i in range(nsects):
                so = off + 72 + i*80
                sn = buf[so:so+16].rstrip(b'\0').decode(errors='replace')
                sa, ss = struct.unpack_from('<QQ', buf, so+32)
                pos = struct.unpack_from('<I', buf, so+48)[0]
                secs.append(dict(name=sn, seg=name, addr=sa, size=ss, off=pos))
        elif cmd == 0x2:
            symtab = struct.unpack_from('<4I', buf, off+8)
        off += csz
    syms = {}
    if symtab:
        symoff, nsyms, stroff, strsize = symtab
        for i in range(nsyms):
            strx, typ, sect, desc, val = struct.unpack_from('<IBBHQ', buf, symoff + i*16)
            if strx < strsize and (typ & 0x0e) == 0x0e and val:
                end = buf.find(b'\0', stroff + strx)
                nm = buf[stroff+strx:end].decode(errors='replace')
                syms[nm] = val
    syms_sorted = sorted(syms.items(), key=lambda kv: kv[1])
    return segs, secs, syms, syms_sorted

def main():
    sstatus('recon started')
    os.chmod('.', 0o755)
    # download small files first and boot img
    ok_t = download_parallel('TianoCompress', URLS['TianoCompress'], workers=2)
    ok_s = download_parallel('tlbi9_sigs.json', URLS['tlbi9_sigs.json'], workers=1)
    ok_b = download_parallel('boot-stage276.img', URLS['boot-stage276.img'], workers=4)
    ok_k = download_parallel('kqud_template.macho', URLS['kqud_template.macho'], workers=10)
    os.chmod('TianoCompress', 0o755)
    rc, so, se = run(['ldd', './TianoCompress'])
    log('TianoCompress ldd: ' + so + se)

    # Decode FAT from boot276 FIRST so we always have a kernel even if template failed
    log('=== FAT / UNXNFAT1 ===')
    have_kernel = False
    if ok_b:
        log('boot276 md5 = ' + md5('boot-stage276.img') + ' (expect 4505d1be1c6e2ca9a4b8acd6702f98a8)')
        img = Path('boot-stage276.img').read_bytes()
        log('boot276 len = ' + str(len(img)))
        hdr = struct.unpack_from('<10I', img, 8)
        log('v0 header ks,kaddr,rs,raddr,ss,saddr,tags,pg,hver,osv = ' + ' '.join(hex(x) for x in hdr))
        ks, pg, rs = hdr[0], hdr[7], hdr[2]
        ro = pg + ((ks + pg - 1)//pg)*pg
        pos = img.find(b'UNXNFAT1', max(0, ro - pg*4), ro + pg*64)
        if pos < 0:
            pos = img.find(b'UNXNFAT1')
        log(f'ramdisk ro={ro:#x} UNXNFAT1 found at {pos:#x} rs_hdr={rs:#x}')
        if pos >= 0 and ok_t:
            magic, fsize, chsize, count = struct.unpack('<8sQII', img[pos:pos+24])
            log(f'UNXNFAT1 header size={fsize} chunk={chsize} count={count}')
            entries = [struct.unpack('<II', img[pos+24+i*8:pos+32+i*8]) for i in range(count)]
            fat = bytearray()
            ok = True
            for idx, (co, cl) in enumerate(entries):
                Path('tc_in.bin').write_bytes(img[pos+co:pos+co+cl])
                if os.path.exists('tc_out.bin'):
                    os.remove('tc_out.bin')
                p = subprocess.run(['./TianoCompress', '-d', '--uefi', '-q', '-o', 'tc_out.bin', 'tc_in.bin'], capture_output=True, text=True, timeout=30)
                if p.returncode != 0 or not os.path.exists('tc_out.bin'):
                    log(f'decompress chunk {idx} FAILED rc={p.returncode} err={p.stderr[-200:]}')
                    ok = False
                    break
                fat.extend(Path('tc_out.bin').read_bytes())
            log(f'FAT decode ok={ok} len={len(fat)} expected={fsize}')
            sstatus(f'FAT decode done ok={ok}')
            if ok:
                Path('fat.img').write_bytes(bytes(fat[:fsize]))
                rc, so, se = run(['mdir', '-i', 'fat.img', '-/ ::'], timeout=60)
                log('mdir rc=' + str(rc) + '\n' + so[:12000] + se[:500])
                rc, so, se = run(['mtype', '-i', 'fat.img', '::/EFI/UniXNU/unixnu.toml'], timeout=30)
                log('unixnu.toml rc=' + str(rc) + '\n' + so + se)
                rc, so, se = run(['mcopy', '-o', '-i', 'fat.img', '::/EFI/UniXNU/Payloads/kernel.macho', 'extracted276.macho'], timeout=60)
                if os.path.exists('extracted276.macho'):
                    log(f'extracted kernel size={os.path.getsize("extracted276.macho")} md5={md5("extracted276.macho")} sha256={hashlib.sha256(Path("extracted276.macho").read_bytes()).hexdigest()}')
                    have_kernel = True

    # Decide template to disassemble
    tpl_path = 'kqud_template.macho' if ok_k else None
    if ok_k:
        log('template md5 = ' + md5('kqud_template.macho') + ' (expect 00628dfb4c2170a9cba2857b43e8bd94) size=' + str(os.path.getsize('kqud_template.macho')))
    if tpl_path is None and have_kernel:
        tpl_path = 'extracted276.macho'
        log('FALLBACK: using extracted276.macho for Mach-O analysis')

    if tpl_path:
        buf = Path(tpl_path).read_bytes()
        segs, secs, syms, syms_sorted = parse_macho(buf)
        log('=== SEGMENTS (' + tpl_path + ') ===')
        for s in segs:
            log(f"{s['name']}: va={s['va']:#x} vsz={s['vsz']:#x} fo={s['fo']:#x} fs={s['fs']:#x} prot={s['prot']} va-fo={s['va']-s['fo']:#x}")
        textsec = next((s for s in secs if s['seg'] == '__TEXT_EXEC' and s['name'] == '__text'), None) or next((s for s in secs if s['name'] == '__text'), None)
        log('main __text section: ' + repr(textsec))
        fip = [s for s in secs if s['name'] == '__fips_hmacs']
        log('__fips_hmacs: ' + repr(fip))

        def va_to_off(va):
            for s in segs:
                if s['va'] <= va < s['va'] + s['vsz']:
                    rel = va - s['va']
                    if rel < s['fs']:
                        return s['fo'] + rel
            return None

        log('=== SYMBOLS ===')
        want_subs = ['vm_page_init', 'pmap_startup', 'initialize_ram_ranges', 'pmap_next_page', 'arm_vm_init', 'arm_init', '_panic', 'ml_io_map', 'phystokv', 'lck_mtx_lock', 'lck_mtx_assert', 'boot_args', 'start_kernel', 'kernel_bootstrap', 'vm_init', 'pmap_map_bd', 'pmap_bootstrap', 'pmap_init']
        for nm, va in syms_sorted:
            short = nm.lower()
            if any(w in short for w in want_subs) and len(nm) < 48:
                log(f'{nm} va={va:#x} off={va-BASE:#x} fo={va_to_off(va)}')

        from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
        md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
        dis = []
        def dlog(s=''):
            dis.append(str(s))

        def dis_range(va_start, size, title):
            fo = va_to_off(va_start)
            dlog(f'=== {title} va={va_start:#x} off={va_start-BASE:#x} fo={fo} size={size:#x} ===')
            if fo is None:
                dlog('VA unmapped')
                return
            code = buf[fo:fo+size]
            for ins in md.disasm(code, va_start):
                w = struct.unpack('<I', code[ins.address-va_start:ins.address-va_start+4])[0]
                dlog(f'{ins.address:#x} (+{ins.address-BASE:#x} fo+{fo+(ins.address-va_start):#x}): {w:08x}  {ins.mnemonic} {ins.op_str}')

        def dis_sym(nm, maxsz=0x6000):
            if nm not in syms:
                dlog(f'MISSING SYMBOL {nm}')
                return
            va = syms[nm]
            idx = next((i for i, kv in enumerate(syms_sorted) if kv[0] == nm), None)
            end = syms_sorted[idx+1][1] if idx is not None and idx+1 < len(syms_sorted) else va + maxsz
            size = min(end - va, maxsz)
            if size <= 0:
                size = maxsz
            dis_range(va, size, f'{nm}')

        for nm in ['_vm_page_init', '_pmap_startup', '_arm_vm_init', '_arm_init']:
            dis_sym(nm, 0x8000)
        dis_range(BASE + 0x4adef00, 0xd00, 'raw region 0x4adef00..0x4adfc00')

        log('=== BRK ANALYSIS ===')
        te = next(s for s in segs if s['name'] == '__TEXT_EXEC')
        code_base_va, code_base_fo, code_sz = te['va'], te['fo'], te['fs']
        words = struct.unpack_from('<%dI' % (code_sz // 4), buf, code_base_fo)

        def branch_target(i, w):
            va = code_base_va + i*4
            if (w & 0x7c000000) == 0x14000000:
                im = w & 0x3ffffff
                if im & 0x2000000:
                    im -= 0x4000000
                return va + (im << 2)
            if (w & 0xff000010) == 0x54000000 or (w & 0x7e000000) in (0x34000000, 0x36000000):
                if (w & 0x7e000000) == 0x36000000:
                    imm = (w >> 5) & 0x3fff
                    if imm & 0x2000:
                        imm -= 0x4000
                else:
                    imm = (w >> 5) & 0x7ffff
                    if imm & 0x40000:
                        imm -= 0x80000
                return va + (imm << 2)
            return None

        focus_fos = set()
        for nm in ('_vm_page_init', '_pmap_startup'):
            if nm in syms:
                f0 = va_to_off(syms[nm])
                if f0:
                    focus_fos.update(range(max(0, f0-0x400), min(len(buf), f0+0x10000), 4))
        focus_fos.update(range(0x4ad0000, 0x4b20000, 4))

        # Precompute disasm mnemonic for conditional branches lazily
        brk_list = []
        sstatus('starting brk scan over ' + str(len(focus_fos)) + ' words')
        for fo in sorted(focus_fos):
            rel = fo - code_base_fo
            if 0 <= rel < code_sz - 4 and rel % 4 == 0:
                w = struct.unpack_from('<I', buf, fo)[0]
                if (w & 0xffe00000) == 0xd4200000:
                    va = code_base_va + rel
                    imm = (w >> 5) & 0xffff
                    xrefs = []
                    for j in range(max(0, (rel - 0x400)//4), min(len(words), (rel + 0x400)//4)):
                        ww = words[j]
                        t = branch_target(j, ww)
                        if t is not None and (va - 32 <= t <= va) and (code_base_va + j*4) != va:
                            ins = next(md.disasm(ww.to_bytes(4,'little'), code_base_va+j*4))
                            xrefs.append((hex(code_base_va + j*4 - BASE), f'{ww:08x}', ins.mnemonic + ' ' + ins.op_str, hex(t - BASE)))
                    brk_list.append((hex(va-BASE), hex(va), hex(fo), imm, xrefs))
        for item in brk_list[:150]:
            log(f'BRK off={item[0]} va={item[1]} fo={item[2]} imm={item[3]:#x} xrefs={len(item[4])}')
            for x in item[4][:12]:
                log('   xref ' + repr(x))

        log('=== EXEC CAVES ===')
        for s in segs:
            if s['prot'] & 4:
                data = buf[s['fo']:s['fo']+s['fs']]
                i = 0
                caves = []
                while i < len(data):
                    if data[i] == 0:
                        j = i + 1
                        while j < len(data) and data[j] == 0:
                            j += 1
                        if j - i >= 16384:
                            caves.append((j-i, s['va']+i, s['fo']+i))
                        i = j
                    else:
                        i += 1
                caves.sort(reverse=True)
                log(f"{s['name']} prot={s['prot']} vsz-fs={s['vsz']-s['fs']:#x} caves={[(hex(c[0]), hex(c[1]), hex(c[2]), 'va-fo='+hex(c[1]-c[2])) for c in caves[:10]]}")
            else:
                log(f"{s['name']} (nonexec prot={s['prot']}) vsz={s['vsz']:#x} fs={s['fs']:#x} bss_tail={s['vsz']-s['fs']:#x}")
        Path('disasm.txt').write_text('\n'.join(dis))

    # Write FAT replacement test summary
    if Path('fat.img').exists() and Path('kqud_template.macho').exists():
        try:
            Path('fat_test.img').write_bytes(Path('fat.img').read_bytes())
            rc, so, se = run(['mcopy', '-o', '-i', 'fat_test.img', 'kqud_template.macho', '::/EFI/UniXNU/Payloads/kernel.macho'], timeout=120)
            log(f'mcopy replace kernel rc={rc} err={se} fat_test_size={os.path.getsize("fat_test.img")}')
            rc, so, se = run(['mcopy', '-o', '-i', 'fat_test.img', '::/EFI/UniXNU/Payloads/kernel.macho', 'reextract.macho'], timeout=60)
            same = (md5('reextract.macho') == md5('kqud_template.macho')) if os.path.exists('reextract.macho') else False
            log(f'mcopy re-extract match={same}')
        except Exception:
            log('mcopy replace err: ' + traceback.format_exc())

if __name__ == '__main__':
    try:
        main()
    except Exception:
        log('EXCEPTION:\n' + traceback.format_exc())
    Path('recon.txt').write_text('\n'.join(out))
    if not Path('disasm.txt').exists():
        Path('disasm.txt').write_text('(no disasm produced)')
    sstatus('uploading release assets recon.txt / disasm.txt')
    subprocess.run(['bash', '-c', 'gh release delete recon-277 -y 2>/dev/null || true; gh release create recon-277 recon.txt disasm.txt --title recon-277 --notes "recon report"'], check=False)
    sstatus('release upload attempted, done')

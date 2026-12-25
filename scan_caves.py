import hashlib, os, struct, subprocess, traceback, time
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor

BOOT = 'https://aka.doubaocdn.com/s/tXzYhAu8vO'
TIANO = 'https://aka.doubaocdn.com/s/KzATVb4Qme'
K276 = 'e42e9418ce01c5c4a83ecef564a44ba1'
KLEN = 142557184
BASE = 0xfffffff007004000
KPA = 0x80040000
log_lines = []
def log(s=''):
    s = str(s); log_lines.append(s); print(s, flush=True)

def run(cmd, tmo=300):
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=tmo)
    return p.returncode, p.stdout, p.stderr

def rsize(url):
    run(['bash','-c','curl -sSL --max-time 30 -r 0-0 -D hdr.txt -o /dev/null "' + url + '"'], 60)
    for line in Path('hdr.txt').read_text(errors='replace').splitlines():
        if line.lower().startswith('content-range:'):
            p = line.split('/')[-1].strip()
            if p.isdigit():
                return int(p)
    return None

def dl(name, url, workers=10):
    size = rsize(url)
    log(f'[dl] {name} size={size}')
    ch = (size + workers - 1)//workers
    tasks = [(i, i*ch, min(size-1,(i+1)*ch-1), f'{name}.p{i}') for i in range(workers) if i*ch <= size-1]
    def f(t):
        for _ in range(6):
            rc, so, se = run(['curl','-sSL','--max-time','600','-r',f'{t[1]}-{t[2]}','-o',t[3],url], 620)
            if rc == 0 and os.path.exists(t[3]) and os.path.getsize(t[3]) == t[2]-t[1]+1:
                return True
            time.sleep(3)
        return False
    with ThreadPoolExecutor(max_workers=workers) as ex:
        res = list(ex.map(f, tasks))
    if all(res):
        with open(name,'wb') as out:
            for t in tasks:
                out.write(Path(t[3]).read_bytes())
        for t in tasks:
            os.remove(t[3])
        return True
    log(f'[dl] {name} FAIL {res}')
    return False

def main():
    dl('boot276.img', BOOT, 10)
    dl('TianoCompress', TIANO, 2)
    os.chmod('TianoCompress', 0o755)
    img = Path('boot276.img').read_bytes()
    ks = struct.unpack_from('<I', img, 8)[0]
    pg = struct.unpack_from('<I', img, 36)[0]
    ro = pg + ((ks + pg - 1)//pg)*pg
    pos = img.find(b'UNXNFAT1', ro - pg*4, min(len(img), ro + pg*64))
    magic, fsize, chsize, count = struct.unpack('<8sQII', img[pos:pos+24])
    ents = [struct.unpack('<II', img[pos+24+i*8:pos+32+i*8]) for i in range(count)]
    def dec(co, cl):
        Path('a.bin').write_bytes(img[pos+co:pos+co+cl])
        if os.path.exists('b.bin'):
            os.remove('b.bin')
        rc, so, se = run(['./TianoCompress','-d','--uefi','-q','-o','b.bin','a.bin'], 120)
        if rc != 0:
            raise RuntimeError('decode ' + se[-100:])
        return Path('b.bin').read_bytes()
    fat = bytearray()
    for co, cl in ents:
        fat.extend(dec(co, cl))
    fat = fat[:fsize]
    koff = -1; i = 0
    while True:
        j = fat.find(b'\xcf\xfa\xed\xfe', i)
        if j < 0:
            break
        if j + KLEN <= len(fat) and hashlib.md5(bytes(fat[j:j+KLEN])).hexdigest() == K276:
            koff = j; break
        i = j + 1
    if koff < 0:
        raise RuntimeError('kernel not found')
    log(f'koff={koff:#x}')
    k = bytes(fat[koff:koff+KLEN])
    ncmds, sizeofcmds = struct.unpack_from('<II', k, 16)
    log(f'ncmds={ncmds} sizeofcmds={sizeofcmds:#x}')
    off = 32
    te = None
    for _ in range(ncmds):
        cmd, cmdsz = struct.unpack_from('<II', k, off)
        if cmd == 0x19 and cmdsz >= 72:
            segname = k[off+8:off+24].rstrip(b'\x00').decode('latin1')
            vmaddr, vmsize, fileoff, filesize = struct.unpack_from('<QQQQ', k, off+24)
            nsects = struct.unpack_from('<I', k, off+64)[0]
            if segname == '__TEXT_EXEC':
                te = (vmaddr, vmsize, fileoff, filesize, nsects, off)
        off += cmdsz
    if not te:
        raise RuntimeError('no __TEXT_EXEC')
    vmaddr, vmsize, fileoff, filesize, nsects, seg_off = te
    log(f'__TEXT_EXEC va={vmaddr:#x} vsz={vmsize:#x} fo={fileoff:#x} fs={filesize:#x} nsects={nsects}')
    secs = []
    p = seg_off + 72
    for _ in range(nsects):
        sectname = k[p:p+16].rstrip(b'\x00').decode('latin1')
        sseg = k[p+16:p+32].rstrip(b'\x00').decode('latin1')
        addr, size = struct.unpack_from('<QQ', k, p+32)
        soff = struct.unpack_from('<I', k, p+48)[0]
        if size:
            secs.append((addr, addr+size, sectname, soff))
        p += 80
    log(f'sections parsed={len(secs)}')
    def covered(start, end):
        for a, b, n, o in secs:
            if start < b and end > a:
                return n
        return None
    seg_start = fileoff
    seg_end = fileoff + filesize
    cave = []
    fs_va = vmaddr
    i = seg_start
    while i < seg_end:
        if k[i] == 0:
            j = i
            while j < seg_end and k[j] == 0:
                j += 1
            ln = j - i
            if ln >= 4096:
                va = fs_va + (i - seg_start)
                pa = KPA + i
                c = covered(va, va + ln)
                cave.append((ln, i, va, pa, c))
            i = j
        else:
            i += 1
    cave.sort(reverse=True)
    log(f'candidates>=4K: {len(cave)}')
    out = []
    for ln, fo, va, pa, c in cave[:20]:
        line = f'cave len={ln:#x} fo={fo:#x} va={va:#x} pa={pa:#x} in_section={c}'
        log(line); out.append(line)
    Path('out').mkdir(exist_ok=True)
    Path('out/caves.txt').write_text('\n'.join(out) + '\n\n' + '\n'.join(log_lines))
    subprocess.run(['bash','-c','git config user.name ci && git config user.email ci@local && git add -f out && git commit -m "cave scan [skip ci]" && (git pull --rebase -q || true) && git push -q'], check=False, timeout=600)

if __name__ == '__main__':
    try:
        main()
    except BaseException:
        log('EXCEPTION:\n' + traceback.format_exc())
    Path('out').mkdir(exist_ok=True)
    Path('out/caves.txt').write_text('\n'.join(log_lines))
    subprocess.run(['bash','-c','git config user.name ci && git config user.email ci@local && git add -f out && git commit -m "cave scan log [skip ci]" && (git pull --rebase -q || true) && git push -q'], check=False, timeout=300)

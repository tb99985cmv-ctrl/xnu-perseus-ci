import hashlib, os, struct, subprocess, traceback, time
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor

BOOT = 'https://aka.doubaocdn.com/s/tXzYhAu8vO'
TIANO = 'https://aka.doubaocdn.com/s/KzATVb4Qme'
NOP = 0xd503201f
KLEN = 142557184
K276 = 'e42e9418ce01c5c4a83ecef564a44ba1'
K277 = '6e53a18f21aea76ea2e6c0331e61c262'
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
    if not size:
        run(['curl','-fL','--max-time','600','-o',name,url], 620)
        return os.path.exists(name)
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
        log(f'[dl] {name} ok {os.path.getsize(name)}')
        return True
    log(f'[dl] {name} FAIL {res}')
    return False

PATCH = [
    (0x4adfbd8, NOP, 0xd437ff80, 'assert brk bffc -> nop, fall to range check'),
    (0x4adfc28, NOP, 0xd437ff80, 'assert brk bffc -> nop, fall to continuation'),
]

def main():
    dl('boot276.img', BOOT, 10)
    dl('TianoCompress', TIANO, 2)
    os.chmod('TianoCompress', 0o755)
    img = Path('boot276.img').read_bytes()
    ks = struct.unpack_from('<I', img, 8)[0]
    rs = struct.unpack_from('<I', img, 16)[0]
    pg = struct.unpack_from('<I', img, 36)[0]
    ro = pg + ((ks + pg - 1)//pg)*pg
    pos = img.find(b'UNXNFAT1', ro - pg*4, min(len(img), ro + pg*64))
    log(f'ks={ks:#x} rs={rs:#x} page={pg} ro={ro:#x} nat={pos:#x} bootlen={len(img)}')
    magic, fsize, chsize, count = struct.unpack('<8sQII', img[pos:pos+24])
    ents = [struct.unpack('<II', img[pos+24+i*8:pos+32+i*8]) for i in range(count)]
    log(f'FAT fsize={fsize} chunk={chsize} count={count}')
    def dec(co, cl):
        Path('a.bin').write_bytes(img[pos+co:pos+co+cl])
        if os.path.exists('b.bin'):
            os.remove('b.bin')
        rc, so, se = run(['./TianoCompress','-d','--uefi','-q','-o','b.bin','a.bin'], 120)
        if rc != 0:
            raise SystemExit('decode fail ' + se[-200:])
        return Path('b.bin').read_bytes()
    fat = bytearray()
    for co, cl in ents:
        fat.extend(dec(co, cl))
    fat = fat[:fsize]
    log(f'fat_orig len={len(fat)} md5={hashlib.md5(bytes(fat)).hexdigest()}')
    koff = -1; cands = 0; i = 0
    while True:
        j = fat.find(b'\xcf\xfa\xed\xfe', i)
        if j < 0:
            break
        cands += 1
        if fat[j+32:j+40] == b'__TEXT\x00\x00':
            m = hashlib.md5(bytes(fat[j:j+KLEN])).hexdigest()
            log(f'  candidate {j:#x} __TEXT size-fit={j+KLEN<=len(fat)} md5={m}')
            if koff < 0 and m == K276:
                koff = j
        i = j + 1
    log(f'cands={cands} koff={koff:#x}')
    if koff < 0:
        raise SystemExit('kernel not located in FAT')
    for off, new, old, desc in PATCH:
        a = koff + off
        cur = struct.unpack_from('<I', fat, a)[0]
        log(f'PATCH fileoff={off:#x} fat={a:#x} {desc} ({cur:08x}->{new:08x}) match={cur==old}')
        struct.pack_into('<I', fat, a, new)
    kmd5 = hashlib.md5(bytes(fat[koff:koff+KLEN])).hexdigest()
    log(f'k-patched md5={kmd5} expect={K277} ok={kmd5==K277}')
    out = bytearray(struct.pack('<8sQII', b'UNXNFAT1', fsize, chsize, count))
    out.extend(bytes(8*count))
    changed = 0
    for i, (co, cl) in enumerate(ents):
        seg_n = bytes(fat[i*chsize:(i+1)*chsize])
        seg_o = img[pos+co:pos+co+cl]
        rec = False
        try:
            Path('t.bin').write_bytes(seg_o)
            if os.path.exists('td.bin'):
                os.remove('td.bin')
            rc, so, se = run(['./TianoCompress','-d','--uefi','-q','-o','td.bin','t.bin'], 120)
            rec = (rc != 0) or Path('td.bin').read_bytes() != seg_n
        except Exception:
            rec = True
        if rec:
            changed += 1
            Path('c.bin').write_bytes(seg_n)
            if os.path.exists('d.bin'):
                os.remove('d.bin')
            rc, so, se = run(['./TianoCompress','-e','--uefi','-q','-o','d.bin','c.bin'], 120)
            if rc != 0:
                raise SystemExit(f'encode {i} fail ' + se[-200:])
            cb = Path('d.bin').read_bytes()
            log(f'  rechunk {i}: {len(seg_n)} -> {len(cb)} (orig {cl})')
        else:
            cb = seg_o
        struct.pack_into('<II', out, 24+i*8, len(out), len(cb))
        out.extend(cb)
        out.extend(bytes((-len(out)) % 8))
    log(f'changed={changed} newblob={len(out)} origblob={rs} delta={len(out)-rs}')
    nb = bytes(out)
    ver = bytearray()
    ncount = struct.unpack_from('<I', nb, 20)[0]
    for i in range(ncount):
        co, cl = struct.unpack_from('<II', nb, 24+i*8)
        Path('a2.bin').write_bytes(nb[co:co+cl])
        if os.path.exists('b2.bin'):
            os.remove('b2.bin')
        rc, so, se = run(['./TianoCompress','-d','--uefi','-q','-o','b2.bin','a2.bin'], 120)
        if rc != 0:
            raise SystemExit(f'verify decode {i} fail ')
        ver.extend(Path('b2.bin').read_bytes())
    vmd5 = hashlib.md5(bytes(ver[:fsize])).hexdigest()
    log(f'VERIFY fat md5={vmd5} expect={hashlib.md5(bytes(fat)).hexdigest()} ok={vmd5==hashlib.md5(bytes(fat)).hexdigest()}')
    vk = hashlib.md5(bytes(ver[koff:koff+KLEN])).hexdigest()
    log(f'VERIFY kernel md5={vk} ok={vk==K277}')
    new = bytearray(img[:ro])
    new.extend(out)
    total = ro + len(out)
    new.extend(bytes((-total) % pg))
    struct.pack_into('<I', new, 16, len(out))
    Path('boot-281.img').write_bytes(bytes(new))
    h = hashlib.md5(bytes(new)).hexdigest()
    log(f'boot-281.img len={len(new)} md5={h}')
    sz = len(new); part = 7*1024*1024
    Path('out').mkdir(exist_ok=True)
    n = 0
    for i in range(0, sz, part):
        Path(f'out/boot277.part{n}').write_bytes(bytes(new[i:i+part])); n += 1
    Path('out/MANIFEST.txt').write_text(f'total_parts={n}\nfilesize={sz}\npart_bytes={part}\nmd5={h}\n')
    Path('out/build-log.txt').write_text('\n'.join(log_lines))
    subprocess.run(['bash','-c','git config user.name ci && git config user.email ci@local && git add -f out && git commit -m "build281 inplace [skip ci]" && (git pull --rebase -q || true) && git push -q'], check=False, timeout=600)

if __name__ == '__main__':
    try:
        main()
    except Exception:
        log('EXCEPTION:\n' + traceback.format_exc())
    Path('out').mkdir(exist_ok=True)
    Path('out/build-log.txt').write_text('\n'.join(log_lines))
    subprocess.run(['bash','-c','git config user.name ci && git config user.email ci@local && git add -f out && git commit -m "build281 log [skip ci]" && (git pull --rebase -q || true) && git push -q'], check=False, timeout=300)

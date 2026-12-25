import hashlib, os, struct, subprocess, traceback, time
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor

BASE = 0xfffffff007004000
BOOT = 'https://aka.doubaocdn.com/s/tXzYhAu8vO'
TIANO = 'https://aka.doubaocdn.com/s/KzATVb4Qme'
NOP = 0xd503201f
log_lines = []
def log(s=''):
    s = str(s); log_lines.append(s); print(s, flush=True)

def run(cmd, tmo=300):
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=tmo)
    return p.returncode, p.stdout, p.stderr

def rsize(url):
    run(['bash', '-c', 'curl -sSL --max-time 30 -r 0-0 -D hdr.txt -o /dev/null "' + url + '"'], 60)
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
        rc, so, se = run(['curl', '-fL', '--max-time', '600', '-o', name, url], 620)
        return os.path.exists(name)
    ch = (size + workers - 1)//workers
    tasks = [(i, i*ch, min(size-1, (i+1)*ch-1), f'{name}.p{i}') for i in range(workers) if i*ch <= size-1]
    def f(t):
        for _ in range(6):
            rc, so, se = run(['curl', '-sSL', '--max-time', '600', '-r', f'{t[1]}-{t[2]}', '-o', t[3], url], 620)
            if rc == 0 and os.path.exists(t[3]) and os.path.getsize(t[3]) == t[2]-t[1]+1:
                return True
            time.sleep(3)
        return False
    with ThreadPoolExecutor(max_workers=workers) as ex:
        res = list(ex.map(f, tasks))
    if all(res):
        with open(name, 'wb') as out:
            for t in tasks:
                out.write(Path(t[3]).read_bytes())
        for t in tasks:
            os.remove(t[3])
        log(f'[dl] {name} ok {os.path.getsize(name)}')
        return True
    log(f'[dl] {name} FAIL {res}')
    return False

PATCHES = [
    (0x4adfbd8, NOP, 0xd437ff80, 'vm_page_init assert brk #0xbffc -> nop (fall through to range check)'),
    (0x4adfc28, NOP, 0xd437ff80, 'vm_page_init assert brk #0xbffc -> nop (fall through to continuation)'),
]

def main():
    ok_b = dl('boot276.img', BOOT, 10)
    ok_t = dl('TianoCompress', TIANO, 2)
    os.chmod('TianoCompress', 0o755)
    log(f'ready boot={ok_b} tiano={ok_t}')
    img = Path('boot276.img').read_bytes()
    log('boot276 md5=' + hashlib.md5(img).hexdigest() + ' len=' + str(len(img)))
    ks, pg, rs = struct.unpack_from('<I', img, 8)[0], struct.unpack_from('<I', img, 32)[0], struct.unpack_from('<I', img, 16)[0]
    ro = pg + ((ks + pg - 1)//pg)*pg
    pos = img.find(b'UNXNFAT1', ro - pg*4, min(len(img), ro + pg*64))
    log(f'ks={ks:#x} pg={pg:#x} rs={rs:#x} ro={ro:#x} nat={pos:#x}')
    magic, fsize, chsize, count = struct.unpack('<8sQII', img[pos:pos+24])
    log(f'FAT {fsize} chunk {chsize} count {count}')
    ents = [struct.unpack('<II', img[pos+24+i*8:pos+32+i*8]) for i in range(count)]
    fat = bytearray()
    for i, (co, cl) in enumerate(ents):
        Path('a.bin').write_bytes(img[pos+co:pos+co+cl])
        if os.path.exists('b.bin'):
            os.remove('b.bin')
        rc, so, se = run(['./TianoCompress', '-d', '--uefi', '-q', '-o', 'b.bin', 'a.bin'], 120)
        if rc != 0:
            raise SystemExit(f'decompress {i} failed {se[-200:]}')
        fat.extend(Path('b.bin').read_bytes())
    log(f'FAT decoded {len(fat)}')
    Path('fat.img').write_bytes(bytes(fat[:fsize]))
    rc, so, se = run(['mcopy', '-o', '-i', 'fat.img', '::/EFI/UniXNU/Payloads/kernel.macho', 'k276.macho'], 240)
    log(f'extract rc={rc} {se[-200:]} size={os.path.getsize("k276.macho")}')
    kb = bytearray(Path('k276.macho').read_bytes())
    log('k276 md5=' + hashlib.md5(kb).hexdigest())
    for off, new, old, desc in PATCHES:
        cur = struct.unpack_from('<I', kb, off)[0]
        if cur != old:
            log(f'WARN patch {off:#x} expected {old:08x} found {cur:08x} -> still force')
        struct.pack_into('<I', kb, off, new)
        log(f'PATCH {off:#x} {desc} ({cur:08x}->{new:08x})')
    Path('k277.macho').write_bytes(bytes(kb))
    log('k277 md5=' + hashlib.md5(bytes(kb)).hexdigest())
    rc, so, se = run(['mcopy', '-o', '-i', 'fat.img', 'k277.macho', '::/EFI/UniXNU/Payloads/kernel.macho'], 240)
    log(f'mcopy in rc={rc} {se[-200:]}')
    rc, so, se = run(['mcopy', '-o', '-i', 'fat.img', '::/EFI/UniXNU/Payloads/kernel.macho', 'verify.macho'], 240)
    log('roundtrip md5=' + hashlib.md5(Path('verify.macho').read_bytes()).hexdigest())
    # recompress FAT
    fatb = Path('fat.img').read_bytes()
    cnt = (len(fatb) + chsize - 1)//chsize
    hdr = struct.pack('<8sQII', b'UNXNFAT1', len(fatb), chsize, cnt)
    out = bytearray(hdr)
    out.extend(bytes(8*cnt))
    for i in range(cnt):
        Path('c.bin').write_bytes(fatb[i*chsize:(i+1)*chsize])
        if os.path.exists('d.bin'):
            os.remove('d.bin')
        rc, so, se = run(['./TianoCompress', '-e', '--uefi', '-q', '-o', 'd.bin', 'c.bin'], 120)
        if rc != 0:
            raise SystemExit(f'compress {i} failed {se[-200:]}')
        cb = Path('d.bin').read_bytes()
        struct.pack_into('<II', out, 24+i*8, len(out), len(cb))
        out.extend(cb)
        out.extend(bytes((-len(out)) % 8))
    log(f'new FAT blob {len(out)} (orig {rs})')
    new = bytearray(img[:ro])
    new.extend(out)
    total = ro + len(out)
    while len(new) % pg:
        new.append(0)
    struct.pack_into('<I', new, 16, len(out))
    struct.pack_into('<I', new, 20, struct.unpack_from('<I', img, 20)[0])
    Path('boot-277.img').write_bytes(bytes(new))
    log(f'boot-277.img len={len(new)} md5=' + hashlib.md5(bytes(new)).hexdigest())
    # split for delivery
    sz = os.path.getsize('boot-277.img')
    part = 7*1024*1024
    Path('out').mkdir(exist_ok=True)
    n = 0
    for i in range(0, sz, part):
        Path(f'out/boot277.part{n}').write_bytes(bytes(new[i:i+part]))
        log(f'part{n} size={len(bytes(new[i:i+part]))}')
        n += 1
    Path('out/MANIFEST.txt').write_text(f'total_parts={n}\nfilesize={sz}\npart_bytes={part}\nmd5={hashlib.md5(bytes(new)).hexdigest()}\n')
    Path('out/build-log.txt').write_text('\n'.join(log_lines))
    subprocess.run(['bash', '-c', 'git config user.name ci && git config user.email ci@local && git add -f out && git commit -m "build277 out [skip ci]" && (git pull --rebase -q || true) && git push -q'], check=False, timeout=600)

if __name__ == '__main__':
    try:
        main()
    except Exception:
        log('EXCEPTION:\n' + traceback.format_exc())
    Path('out').mkdir(exist_ok=True)
    Path('out/build-log.txt').write_text('\n'.join(log_lines))
    subprocess.run(['bash', '-c', 'git config user.name ci && git config user.email ci@local && git add -f out && git commit -m "build277 log [skip ci]" && (git pull --rebase -q || true) && git push -q'], check=False, timeout=300)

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
        run(['curl', '-fL', '--max-time', '600', '-o', name, url], 620)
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
    (0x4adfbd8, NOP, 0xd437ff80, 'assert brk #0xbffc -> nop (fall through to range check)'),
    (0x4adfc28, NOP, 0xd437ff80, 'assert brk #0xbffc -> nop (fall through to continuation)'),
]

def main():
    dl('boot276.img', BOOT, 10)
    dl('TianoCompress', TIANO, 2)
    os.chmod('TianoCompress', 0o755)
    img = Path('boot276.img').read_bytes()
    ks = struct.unpack_from('<I', img, 8)[0]
    rs = struct.unpack_from('<I', img, 16)[0]
    pg = struct.unpack_from('<I', img, 36)[0]
    log(f'ks={ks:#x} rs={rs:#x} page={pg}')
    ro = pg + ((ks + pg - 1)//pg)*pg
    pos = img.find(b'UNXNFAT1', ro - pg*4, min(len(img), ro + pg*64))
    log(f'ro={ro:#x} nat={pos:#x} bootlen={len(img)}')
    magic, fsize, chsize, count = struct.unpack('<8sQII', img[pos:pos+24])
    ents = [struct.unpack('<II', img[pos+24+i*8:pos+32+i*8]) for i in range(count)]
    log(f'FAT {fsize} chunk {chsize} count {count}')
    def dec(co, cl):
        Path('a.bin').write_bytes(img[pos+co:pos+co+cl])
        if os.path.exists('b.bin'):
            os.remove('b.bin')
        rc, so, se = run(['./TianoCompress', '-d', '--uefi', '-q', '-o', 'b.bin', 'a.bin'], 120)
        if rc != 0:
            raise SystemExit(f'decode fail {se[-200:]}')
        return Path('b.bin').read_bytes()
    fat_orig = bytearray()
    for i, (co, cl) in enumerate(ents):
        fat_orig.extend(dec(co, cl))
    log(f'fat_orig {len(fat_orig)} md5={hashlib.md5(bytes(fat_orig[:fsize])).hexdigest()}')
    Path('fat.img').write_bytes(bytes(fat_orig[:fsize]))
    rc, so, se = run(['mcopy', '-o', '-i', 'fat.img', '::/EFI/UniXNU/Payloads/kernel.macho', 'k276.macho'], 240)
    log(f'extract rc={rc} size={os.path.getsize("k276.macho")} md5={hashlib.md5(Path("k276.macho").read_bytes()).hexdigest()}')
    kb = bytearray(Path('k276.macho').read_bytes())
    for off, new, old, desc in PATCHES:
        cur = struct.unpack_from('<I', kb, off)[0]
        log(f'PATCH {off:#x} {desc} ({cur:08x}->{new:08x}) match={cur==old}')
        struct.pack_into('<I', kb, off, new)
    Path('k277.macho').write_bytes(bytes(kb))
    log('k277 md5=' + hashlib.md5(bytes(kb)).hexdigest())
    Path('fat.img').write_bytes(bytes(fat_orig[:fsize]))
    rc, so, se = run(['mcopy', '-o', '-i', 'fat.img', 'k277.macho', '::/EFI/UniXNU/Payloads/kernel.macho'], 240)
    log(f'mcopy rc={rc} {se[-100:]}')
    fat_new = Path('fat.img').read_bytes()
    log(f'fat_new {len(fat_new)} md5={hashlib.md5(fat_new).hexdigest()}')
    # build container: reuse compressed chunks when unchanged
    out = bytearray(struct.pack('<8sQII', b'UNXNFAT1', len(fat_new), chsize, count))
    out.extend(bytes(8*count))
    changed = 0
    for i, (co, cl) in enumerate(ents):
        seg_o = fat_orig[i*chsize:(i+1)*chsize]
        seg_n = fat_new[i*chsize:(i+1)*chsize]
        if seg_o == seg_n and len(seg_n) == len(seg_o):
            cb = img[pos+co:pos+co+cl]
        else:
            changed += 1
            Path('c.bin').write_bytes(seg_n)
            if os.path.exists('d.bin'):
                os.remove('d.bin')
            rc, so, se = run(['./TianoCompress', '-e', '--uefi', '-q', '-o', 'd.bin', 'c.bin'], 120)
            if rc != 0:
                raise SystemExit(f'encode {i} fail {se[-200:]}')
            cb = Path('d.bin').read_bytes()
            log(f'  recompressed chunk {i}: {len(seg_n)} -> {len(cb)} (orig {cl})')
        struct.pack_into('<II', out, 24+i*8, len(out), len(cb))
        out.extend(cb)
        out.extend(bytes((-len(out)) % 8))
    log(f'changed chunks={changed} new blob={len(out)} orig={rs}')
    # verify decode roundtrip of the new container
    Path('nat.bin').write_bytes(bytes(out))
    ver = bytearray()
    nb = bytes(out)
    ncount = struct.unpack_from('<I', nb, 20)[0]
    for i in range(ncount):
        co, cl = struct.unpack_from('<II', nb, 24+i*8)
        Path('a2.bin').write_bytes(nb[co:co+cl])
        if os.path.exists('b2.bin'):
            os.remove('b2.bin')
        rc, so, se = run(['./TianoCompress', '-d', '--uefi', '-q', '-o', 'b2.bin', 'a2.bin'], 120)
        if rc != 0:
            raise SystemExit(f'verify decode chunk {i} fail {se[-200:]}')
        ver.extend(Path('b2.bin').read_bytes())
    vmd5 = hashlib.md5(bytes(ver[:len(fat_new)])).hexdigest()
    log(f'VERIFY decoded len={len(ver)} md5={vmd5} expect={hashlib.md5(fat_new).hexdigest()} ok={vmd5==hashlib.md5(fat_new).hexdigest()}')
    new = bytearray(img[:ro])
    new.extend(out)
    total = ro + len(out)
    pad = (-total) % pg
    new.extend(bytes(pad))
    struct.pack_into('<I', new, 16, len(out))
    Path('boot-277.img').write_bytes(bytes(new))
    log(f'boot-277.img len={len(new)} expected_len={((total+pg-1)//pg)*pg} md5=' + hashlib.md5(bytes(new)).hexdigest())
    sz = len(new)
    part = 7*1024*1024
    Path('out').mkdir(exist_ok=True)
    n = 0
    for i in range(0, sz, part):
        Path(f'out/boot277.part{n}').write_bytes(bytes(new[i:i+part]))
        n += 1
    Path('out/MANIFEST.txt').write_text(f'total_parts={n}\nfilesize={sz}\npart_bytes={part}\nmd5={hashlib.md5(bytes(new)).hexdigest()}\n')
    Path('out/build-log.txt').write_text('\n'.join(log_lines))
    subprocess.run(['bash', '-c', 'git config user.name ci && git config user.email ci@local && git add -f out && git commit -m "build277v2 [skip ci]" && (git pull --rebase -q || true) && git push -q'], check=False, timeout=600)

if __name__ == '__main__':
    try:
        main()
    except Exception:
        log('EXCEPTION:\n' + traceback.format_exc())
    Path('out').mkdir(exist_ok=True)
    Path('out/build-log.txt').write_text('\n'.join(log_lines))
    subprocess.run(['bash', '-c', 'git config user.name ci && git config user.email ci@local && git add -f out && git commit -m "build277v2 log [skip ci]" && (git pull --rebase -q || true) && git push -q'], check=False, timeout=300)

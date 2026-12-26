import hashlib, os, struct, subprocess, traceback
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor

BOOT = 'https://aka.doubaocdn.com/s/tXzYhAu8vO'
TIANO = 'https://aka.doubaocdn.com/s/KzATVb4Qme'
NOP = 0xd503201f
KLEN = 142557184
K276 = 'e42e9418ce01c5c4a83ecef564a44ba1'
K277 = '6e53a18f21aea76ea2e6c0331e61c262'
CAVE_FO = 0x5225154
CAVE_VA = 0xfffffff00c229154
CAVE_LEN = 0x2eac
HOOK_FO = 0x4adfbd8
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
    ch = (size + workers - 1)//workers
    tasks = [(i, i*ch, min(size-1,(i+1)*ch-1), f'{name}.p{i}') for i in range(workers) if i*ch <= size-1]
    def f(t):
        for _ in range(6):
            rc, so, se = run(['curl','-sSL','--max-time','600','-r',f'{t[1]}-{t[2]}','-o',t[3],url], 620)
            if rc == 0 and os.path.exists(t[3]) and os.path.getsize(t[3]) == t[2]-t[1]+1:
                return True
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
    raise RuntimeError(f'dl {name} failed')

def build_blob():
    rc, so, se = run(['aarch64-linux-gnu-gcc','-c','-O2','-nostdlib','-ffreestanding',
                      '-fno-stack-protector','-fno-unwind-tables','-fno-asynchronous-unwind-tables',
                      '-march=armv8-a','-mgeneral-regs-only','-o','usbdbg.o','usbdbg.c'], 180)
    log('cc rc=' + str(rc))
    if rc != 0:
        raise RuntimeError('compile fail:\n' + so + se)
    rc, so, se = run(['aarch64-linux-gnu-ld','-Ttext=' + hex(CAVE_VA),'-e','usbdbg_entry',
                      '-o','usbdbg.elf','usbdbg.o'], 120)
    log('ld rc=' + str(rc))
    if rc != 0:
        raise RuntimeError('link fail:\n' + so + se)
    run(['aarch64-linux-gnu-objcopy','-O','binary','-j','.text','usbdbg.elf','usbdbg.bin'], 60)
    blob = Path('usbdbg.bin').read_bytes()
    log(f'blob size={len(blob)} cave={CAVE_LEN} fits={len(blob) <= 0xE00}')
    if len(blob) > 0xE00:
        raise RuntimeError('blob too big for cave')
    return blob

def main():
    dl('boot276.img', BOOT, 10)
    dl('TianoCompress', TIANO, 2)
    os.chmod('TianoCompress', 0o755)
    blob = build_blob()
    img = Path('boot276.img').read_bytes()
    ks = struct.unpack_from('<I', img, 8)[0]
    rs = struct.unpack_from('<I', img, 16)[0]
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
            raise RuntimeError('decode fail')
        return Path('b.bin').read_bytes()
    fat = bytearray()
    for co, cl in ents:
        fat.extend(dec(co, cl))
    fat = fat[:fsize]
    orig = bytes(fat)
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
    for off in (0x4adfbd8, 0x4adfc28):
        a = koff + off
        cur = struct.unpack_from('<I', fat, a)[0]
        struct.pack_into('<I', fat, a, NOP)
        log(f'NOP {off:#x} old={cur:08x} match={cur==0xd437ff80}')
    cave = koff + CAVE_FO
    fat[cave:cave+len(blob)] = blob
    log(f'blob written at fat={cave:#x} pa={KPA + CAVE_FO:#x} len={len(blob)}')
    site_va = BASE + HOOK_FO
    delta = CAVE_VA - site_va
    log(f'hook site_va={site_va:#x} cave_va={CAVE_VA:#x} delta={delta:#x} inrange={-134217728 <= delta <= 134217724}')
    if delta % 4 != 0 or not (-134217728 <= delta <= 134217724):
        raise RuntimeError('hook out of range')
    enc = 0x94000000 | ((delta >> 2) & 0x03FFFFFF)
    a = koff + HOOK_FO
    struct.pack_into('<I', fat, a, enc)
    log(f'hook encoded {enc:08x} at fat={a:#x}')
    kmd5 = hashlib.md5(bytes(fat[koff:koff+KLEN])).hexdigest()
    log(f'k-patched md5={kmd5}')
    out = bytearray(struct.pack('<8sQII', b'UNXNFAT1', fsize, chsize, count))
    out.extend(bytes(8*count))
    changed = 0
    for i, (co, cl) in enumerate(ents):
        seg_n = bytes(fat[i*chsize:(i+1)*chsize])
        seg_o = orig[i*chsize:(i+1)*chsize]
        if seg_n == seg_o:
            cb = img[pos+co:pos+co+cl]
        else:
            changed += 1
            Path('c.bin').write_bytes(seg_n)
            if os.path.exists('d.bin'):
                os.remove('d.bin')
            rc, so, se = run(['./TianoCompress','-e','--uefi','-q','-o','d.bin','c.bin'], 120)
            if rc != 0:
                raise RuntimeError(f'encode {i} fail')
            cb = Path('d.bin').read_bytes()
            log(f'  rechunk {i}: {len(seg_n)} -> {len(cb)} (orig {cl})')
        struct.pack_into('<II', out, 24+i*8, len(out), len(cb))
        out.extend(cb)
        out.extend(bytes((-len(out)) % 8))
    log(f'changed={changed} newblob={len(out)} origblob={rs}')
    ver = bytearray()
    nb = bytes(out)
    for i in range(struct.unpack_from('<I', nb, 20)[0]):
        co, cl = struct.unpack_from('<II', nb, 24+i*8)
        Path('a2.bin').write_bytes(nb[co:co+cl])
        if os.path.exists('b2.bin'):
            os.remove('b2.bin')
        rc, so, se = run(['./TianoCompress','-d','--uefi','-q','-o','b2.bin','a2.bin'], 120)
        if rc != 0:
            raise RuntimeError('verify decode fail')
        ver.extend(Path('b2.bin').read_bytes())
    ok = hashlib.md5(bytes(ver[:fsize])).hexdigest() == hashlib.md5(bytes(fat)).hexdigest()
    log(f'VERIFY container ok={ok}')
    if not ok:
        raise RuntimeError('roundtrip mismatch')
    new = bytearray(img[:ro])
    new.extend(out)
    total = ro + len(out)
    new.extend(bytes((-total) % pg))
    struct.pack_into('<I', new, 16, len(out))
    Path('boot-cdc1.img').write_bytes(bytes(new))
    h = hashlib.md5(bytes(new)).hexdigest()
    log(f'boot-cdc1.img len={len(new)} md5={h}')
    Path('out').mkdir(exist_ok=True)
    sz = len(new); part = 7*1024*1024; n = 0
    for i in range(0, sz, part):
        Path(f'out/cdc1.part{n}').write_bytes(bytes(new[i:i+part])); n += 1
    Path('out/MANIFEST.txt').write_text(f'total_parts={n}\nfilesize={sz}\npart_bytes={part}\nmd5={h}\n')
    Path('out/build-log.txt').write_text('\n'.join(log_lines))
    log('STATUS: IMAGE READY')
    Path('out/build-log.txt').write_text('\n'.join(log_lines))
    subprocess.run(['bash','-c','git config user.name ci && git config user.email ci@local && git add -f out && git commit -m "cdc1 build [skip ci]" && (git pull --rebase -q || true) && git push -q'], check=False, timeout=600)

if __name__ == '__main__':
    try:
        main()
    except BaseException:
        log('EXCEPTION:\n' + traceback.format_exc())
    Path('out').mkdir(exist_ok=True)
    Path('out/build-log.txt').write_text('\n'.join(log_lines))
    subprocess.run(['bash','-c','git config user.name ci && git config user.email ci@local && git add -f out && git commit -m "cdc1 log [skip ci]" && (git pull --rebase -q || true) && git push -q'], check=False, timeout=300)

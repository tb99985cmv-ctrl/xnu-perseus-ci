import hashlib, os, struct, subprocess, sys, traceback
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor

BOOT = 'https://aka.doubaocdn.com/s/tXzYhAu8vO'
TIANO = 'https://aka.doubaocdn.com/s/KzATVb4Qme'
KLEN = 142557184
K276 = 'e42e9418ce01c5c4a83ecef564a44ba1'
BASE_VA = 0xfffffff007004000
CODE_OFF = 0x200
SEG_SIZE = 0x10000

def run(cmd, tmo=300):
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=tmo)
    return p.returncode, p.stdout, p.stderr

def rsize(url):
    run(['bash','-c','curl -sSL --max-time 30 -r 0-0 -D hdr.txt -o /dev/null "' + url + '"'], 60)
    for line in Path('hdr.txt').read_text(errors='replace').splitlines():
        if line.lower().startswith('content-range:'):
            p = line.split('/')[-1].strip()
            if p.isdigit(): return int(p)
    raise RuntimeError('cannot get size of ' + url)

def dl(name, url, workers=10):
    size = rsize(url)
    ch = (size + workers - 1)//workers
    tasks = [(i, i*ch, min(size-1,(i+1)*ch-1), f'{name}.p{i}') for i in range(workers) if i*ch <= size-1]
    def f(t):
        for _ in range(6):
            rc, so, se = run(['curl','-sSL','--max-time','300','-r',f'{t[1]}-{t[2]}','-o',t[3],url], 320)
            if rc == 0 and os.path.exists(t[3]) and os.path.getsize(t[3]) == t[2]-t[1]+1:
                return True
        return False
    with ThreadPoolExecutor(max_workers=workers) as ex:
        res = list(ex.map(f, tasks))
    if not all(res):
        raise RuntimeError(f'dl {name} failed: {res}')
    with open(name,'wb') as out:
        for t in tasks: out.write(Path(t[3]).read_bytes())
    for t in tasks: os.remove(t[3])
    print(f'[dl] {name} ok {os.path.getsize(name)}', flush=True)

def build_macho_head(bin_bytes):
    assert len(bin_bytes) <= SEG_SIZE - CODE_OFF, f'binary too big {len(bin_bytes)}'
    hdr = struct.pack('<IIIIIIII', 0xfeedfacf, 0x0100000c, 0x80000002, 12, 2, 72+288, 0, 0)
    seg = struct.pack('<II16sQQQQIIII', 0x19, 72, b'__TEXT\x00'+b'\x00'*10, BASE_VA, SEG_SIZE, 0, SEG_SIZE, 7, 7, 0, 0)
    tw = bytearray(288)
    struct.pack_into('<II', tw, 0, 5, 288)
    struct.pack_into('<II', tw, 8, 6, 68)
    struct.pack_into('<Q', tw, 16 + 32*8, BASE_VA + CODE_OFF)
    hdr_all = hdr + seg + bytes(tw)
    assert len(hdr_all) <= CODE_OFF
    payload = hdr_all + b'\x00'*(CODE_OFF - len(hdr_all)) + bin_bytes
    payload += b'\x00'*(SEG_SIZE - len(payload))
    assert len(payload) == SEG_SIZE
    return payload

def main():
    Path('out').mkdir(exist_ok=True)
    log_lines = []
    def log(s=''):
        s = str(s); log_lines.append(s); print(s, flush=True)
        Path('out/fm-build-log.txt').write_text('\n'.join(log_lines))
    cflags = ['-c','-O2','-nostdlib','-ffreestanding','-fno-stack-protector','-fno-unwind-tables','-fno-asynchronous-unwind-tables','-march=armv8-a','-mgeneral-regs-only','-fno-pic','-fno-builtin']
    rc, so, se = run(['aarch64-linux-gnu-gcc'] + cflags + ['-o','fm_c.o','fatmacho/cdc_fm.c'], 180)
    log(f'cc c rc={rc}')
    if rc != 0: raise RuntimeError('c compile failed:\n' + se)
    rc, so, se = run(['aarch64-linux-gnu-gcc'] + cflags + ['-o','fm_s.o','fatmacho/macho.S'], 180)
    log(f'cc s rc={rc}')
    if rc != 0: raise RuntimeError('asm compile failed:\n' + se)
    rc, so, se = run(['aarch64-linux-gnu-ld','-T','fatmacho/link.ld','-o','fm.elf','fm_s.o','fm_c.o'], 120)
    log(f'ld rc={rc}')
    if rc != 0: raise RuntimeError('link failed:\n' + se)
    rc, so, se = run(['aarch64-linux-gnu-objcopy','-O','binary','fm.elf','fm.bin'], 60)
    if rc != 0: raise RuntimeError('objcopy failed')
    b = Path('fm.bin').read_bytes()
    log(f'fm.bin size={len(b)}')
    mhead = build_macho_head(b)

    dl('boot276.img', BOOT, 10)
    dl('TianoCompress', TIANO, 2)
    os.chmod('TianoCompress', 0o755)
    img = Path('boot276.img').read_bytes()

    ks = struct.unpack_from('<I', img, 8)[0]
    rs = struct.unpack_from('<I', img, 16)[0]
    pg = struct.unpack_from('<I', img, 36)[0]
    ro = pg + ((ks + pg - 1)//pg)*pg
    pos = img.find(b'UNXNFAT1', ro - pg*4, min(len(img), ro + pg*64))
    if pos < 0: raise RuntimeError('UNXNFAT1 not found')
    magic, fsize, chsize, count = struct.unpack('<8sQII', img[pos:pos+24])
    ents = [struct.unpack('<II', img[pos+24+i*8:pos+32+i*8]) for i in range(count)]
    fat = bytearray()
    os.makedirs('work', exist_ok=True)
    for co, cl in ents:
        Path('work/a.bin').write_bytes(img[pos+co:pos+co+cl])
        if os.path.exists('work/b.bin'): os.remove('work/b.bin')
        rc, so, se = run(['./TianoCompress','-d','--uefi','-q','-o','work/b.bin','work/a.bin'], 120)
        if rc != 0: raise RuntimeError('decode fail')
        fat.extend(Path('work/b.bin').read_bytes())
    fat = fat[:fsize]
    orig = bytes(fat)

    koff = -1; i = 0
    while True:
        j = fat.find(b'\xcf\xfa\xed\xfe', i)
        if j < 0: break
        if j + KLEN <= len(fat) and hashlib.md5(bytes(fat[j:j+KLEN])).hexdigest() == K276:
            koff = j; break
        i = j + 1
    if koff < 0: raise RuntimeError('original kernel.macho not found')
    log(f'kernel.macho fat offset={koff}')

    # minimal edit: only overwrite first SEG_SIZE (64KB) bytes of kernel.macho
    fat[koff:koff+SEG_SIZE] = mhead

    out = bytearray(struct.pack('<8sQII', b'UNXNFAT1', fsize, chsize, count))
    out.extend(bytes(8*count))
    changed = 0
    for i in range(count):
        seg_n = bytes(fat[i*chsize:(i+1)*chsize])
        seg_o = orig[i*chsize:(i+1)*chsize]
        if seg_n == seg_o:
            cb = img[pos+ents[i][0]:pos+ents[i][0]+ents[i][1]]
        else:
            changed += 1
            Path('work/c.bin').write_bytes(seg_n)
            if os.path.exists('work/d.bin'): os.remove('work/d.bin')
            rc, so, se = run(['./TianoCompress','-e','--uefi','-q','-o','work/d.bin','work/c.bin'], 120)
            if rc != 0: raise RuntimeError(f'encode {i} fail')
            cb = Path('work/d.bin').read_bytes()
            log(f'  rechunk {i}: {len(seg_n)} -> {len(cb)} (orig {ents[i][1]})')
        struct.pack_into('<II', out, 24+i*8, len(out), len(cb))
        out.extend(cb)
        out.extend(bytes((-len(out)) % 8))
    log(f'changed={changed} newblob={len(out)} origrs={rs}')

    ver = bytearray()
    nb = bytes(out)
    for i in range(struct.unpack_from('<I', nb, 20)[0]):
        co, cl = struct.unpack_from('<II', nb, 24+i*8)
        Path('work/a2.bin').write_bytes(nb[co:co+cl])
        if os.path.exists('work/b2.bin'): os.remove('work/b2.bin')
        rc, so, se = run(['./TianoCompress','-d','--uefi','-q','-o','work/b2.bin','work/a2.bin'], 120)
        if rc != 0: raise RuntimeError('verify decode fail')
        ver.extend(Path('work/b2.bin').read_bytes())
    if hashlib.md5(bytes(ver[:fsize])).digest() != hashlib.md5(bytes(fat)).digest():
        raise RuntimeError('roundtrip mismatch')
    log('VERIFY container ok=True')

    new = bytearray(img[:ro])
    new.extend(out)
    new.extend(bytes((-len(new)) % pg))
    struct.pack_into('<I', new, 16, len(out))
    h = hashlib.md5(bytes(new)).hexdigest()
    log(f'boot image len={len(new)} md5={h}')

    for old in list(Path('out').glob('fm.part*')) + list(Path('out').glob('fm2.part*')): old.unlink()
    sz = len(new); part = 7*1024*1024; n = 0
    for i in range(0, sz, part):
        Path(f'out/fm2.part{n}').write_bytes(bytes(new[i:i+part])); n += 1
    Path('out/MANIFEST_FM.txt').write_text(f'total_parts={n}\nfilesize={sz}\npart_bytes={part}\nmd5={h}\n')
    Path('out/fatmacho-boot.img').unlink(missing_ok=True)
    log('STATUS: T1 IMAGE READY')

if __name__ == '__main__':
    import subprocess as sp
    ok = True
    try:
        main()
    except BaseException:
        Path('out').mkdir(exist_ok=True)
        with open('out/fm-build-log.txt','a') as f:
            f.write('\nEXCEPTION:\n' + traceback.format_exc())
        ok = False
    sp.run(['bash','-c','git config user.name ci && git config user.email ci@local && git add -f out/ && (git commit -q -m "fatmacho T1 build [skip ci]" || true) && (git pull --rebase -q || true) && git push -q'], check=False, timeout=600)
    sys.exit(0 if ok else 1)

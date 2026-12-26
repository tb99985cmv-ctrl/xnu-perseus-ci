import gzip, hashlib, io, os, struct, subprocess, traceback
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor

BOOT = 'https://aka.doubaocdn.com/s/tXzYhAu8vO'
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
            if p.isdigit(): return int(p)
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
    if not all(res): raise RuntimeError('dl failed')
    with open(name,'wb') as out:
        for t in tasks: out.write(Path(t[3]).read_bytes())
    for t in tasks: os.remove(t[3])

def build():
    flags = ['-c','-O2','-nostdlib','-ffreestanding','-fno-stack-protector',
             '-fno-unwind-tables','-fno-asynchronous-unwind-tables',
             '-march=armv8-a','-mgeneral-regs-only','-fno-pic']
    for src, out in [('bare/cdc.c','bare_c.o'), ('bare/bare.S','bare_s.o')]:
        rc, so, se = run(['aarch64-linux-gnu-gcc'] + flags + ['-o',out,src])
        log(f'cc {src} rc=' + str(rc))
        if rc: raise RuntimeError('compile fail:\n' + so + se)
    rc, so, se = run(['aarch64-linux-gnu-ld','-T','bare/link.ld','-o','bare.elf','bare_s.o','bare_c.o'])
    log('ld rc=' + str(rc))
    if rc: raise RuntimeError('link fail:\n' + so + se)
    run(['aarch64-linux-gnu-objcopy','-O','binary','bare.elf','bare.bin'])
    b = bytearray(Path('bare.bin').read_bytes())
    while len(b) % 4096: b.append(0)
    struct.pack_into('<Q', b, 8, 0x8000)
    struct.pack_into('<Q', b, 16, len(b))
    struct.pack_into('<Q', b, 24, 0)
    struct.pack_into('<I', b, 56, 0x644d5241)
    buf = io.BytesIO()
    with gzip.GzipFile(filename='', mode='wb', fileobj=buf, mtime=0) as gz:
        gz.write(bytes(b))
    kernel_gz = buf.getvalue()
    log(f'bare raw={len(b)} gzip={len(kernel_gz)}')

    dl('base.img', BOOT, 10)
    base = Path('base.img').read_bytes()
    page = struct.unpack_from('<I', base, 36)[0]
    ksize_base = struct.unpack_from('<I', base, 8)[0]
    rsize_base = struct.unpack_from('<I', base, 16)[0]
    kpad_base = (page - ksize_base % page) % page
    ram_off = page + ksize_base + kpad_base
    ramdisk = base[ram_off:ram_off + rsize_base]

    hdr = bytearray(base[:page])
    struct.pack_into('<I', hdr, 8, len(kernel_gz))
    kpad = (-len(kernel_gz)) % page
    img = bytes(hdr) + kernel_gz + b'\x00'*kpad + ramdisk
    img += b'\x00'*((-len(ramdisk)) % page)
    tail_off = ram_off + rsize_base + ((-rsize_base) % page)
    if tail_off < len(base):
        img += base[tail_off:]

    Path('out').mkdir(exist_ok=True)
    # cleanup old bareimg parts
    for old in Path('out').glob('bareimg.part*'):
        old.unlink()
    part = 7340032
    n = 0
    for i in range(0, len(img), part):
        Path(f'out/bareimg.part{n}').write_bytes(img[i:i+part]); n += 1
    md5 = hashlib.md5(img).hexdigest()
    Path('out/MANIFEST_BARE.txt').write_text(f'total_parts={n}\nfilesize={len(img)}\npart_bytes={part}\nmd5={md5}\n')
    log(f'image size={len(img)} parts={n} md5={md5}')

def main():
    try:
        build()
        log('STATUS: BARE IMAGE READY')
    except Exception:
        log(traceback.format_exc())
    Path('out').mkdir(exist_ok=True)
    Path('out/bare-build-log.txt').write_text('\n'.join(log_lines))
    subprocess.run(['bash','-c','git config user.name ci && git config user.email ci@local && git add -f out/ && git commit -m "bare build [skip ci]" && (git pull --rebase -q || true) && git push'], check=False, timeout=900)

if __name__ == '__main__':
    main()

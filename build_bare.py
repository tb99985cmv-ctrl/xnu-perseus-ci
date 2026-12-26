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
    # pad image to 64KB so decompressed image covers bss region too, set image_size
    while len(b) % 4096: b.append(0)
    struct.pack_into('<Q', b, 8, 0x8000)
    struct.pack_into('<Q', b, 16, len(b))
    struct.pack_into('<Q', b, 24, 0)
    struct.pack_into('<I', b, 56, 0x644d5241)
    raw_len = len(b)
    buf = io.BytesIO()
    with gzip.GzipFile(filename='', mode='wb', fileobj=buf, mtime=0) as gz:
        gz.write(bytes(b))
    kernel_gz = buf.getvalue()
    log(f'bare raw={raw_len} gzip={len(kernel_gz)}')

    dl('base.img', BOOT, 10)
    base = Path('base.img').read_bytes()
    page = struct.unpack_from('<I', base, 36)[0]
    hdr = bytearray(base[:page])
    dummy_ramdisk = gzip.compress(b'', mtime=0)
    struct.pack_into('<I', hdr, 8, len(kernel_gz))
    struct.pack_into('<I', hdr, 16, len(dummy_ramdisk))
    kpad = (-len(kernel_gz)) % page
    rpad = (-len(dummy_ramdisk)) % page
    sha = hashlib.sha1()
    sha.update(kernel_gz); sha.update(struct.pack('<I', len(kernel_gz)))
    sha.update(dummy_ramdisk); sha.update(struct.pack('<I', len(dummy_ramdisk)))
    sha.update(struct.pack('<I', 0)); sha.update(struct.pack('<I', 0))
    hdr[128:160] = sha.digest() + b'\x00'*12
    img = bytes(hdr) + kernel_gz + b'\x00'*kpad + dummy_ramdisk + b'\x00'*rpad
    Path('out').mkdir(exist_ok=True)
    Path('out/boot-bare.img').write_bytes(img)
    md5 = hashlib.md5(img).hexdigest()
    log(f'image size={len(img)} md5={md5}')
    Path('out/MANIFEST_BARE.txt').write_text('filesize=' + str(len(img)) + '\nmd5=' + md5 + '\n')

def main():
    try:
        build()
        log('STATUS: BARE IMAGE READY')
    except Exception:
        log(traceback.format_exc())
    Path('out').mkdir(exist_ok=True)
    Path('out/bare-build-log.txt').write_text('\n'.join(log_lines))
    subprocess.run(['bash','-c','git config user.name ci && git config user.email ci@local && git add -f out/ && git commit -m "bare build [skip ci]" && (git pull --rebase -q || true) && git push'], check=False, timeout=600)

if __name__ == '__main__':
    main()

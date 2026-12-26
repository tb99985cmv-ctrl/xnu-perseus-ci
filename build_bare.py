import hashlib, struct, subprocess, traceback
from pathlib import Path

log_lines = []
def log(s=''):
    s = str(s); log_lines.append(s); print(s, flush=True)

def run(cmd, tmo=300):
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=tmo)
    return p.returncode, p.stdout, p.stderr

def build():
    flags = ['-c','-O2','-nostdlib','-ffreestanding','-fno-stack-protector',
             '-fno-unwind-tables','-fno-asynchronous-unwind-tables',
             '-march=armv8-a','-mgeneral-regs-only','-fno-pic']
    rc, so, se = run(['aarch64-linux-gnu-gcc'] + flags + ['-o','bare_c.o','bare/cdc.c'])
    log('cc c rc=' + str(rc))
    if rc: raise RuntimeError('c compile fail:\n' + so + se)
    rc, so, se = run(['aarch64-linux-gnu-gcc'] + flags + ['-o','bare_s.o','bare/bare.S'])
    log('cc S rc=' + str(rc))
    if rc: raise RuntimeError('asm compile fail:\n' + so + se)
    rc, so, se = run(['aarch64-linux-gnu-ld','-T','bare/link.ld','-o','bare.elf','bare_s.o','bare_c.o'])
    log('ld rc=' + str(rc))
    if rc: raise RuntimeError('link fail:\n' + so + se)
    rc, so, se = run(['aarch64-linux-gnu-objcopy','-O','binary','bare.elf','bare.bin'])
    if rc: raise RuntimeError('objcopy fail:\n' + se)
    b = bytearray(Path('bare.bin').read_bytes())
    log('bare.bin size=' + str(len(b)))
    struct.pack_into('<Q', b, 8, 0)
    struct.pack_into('<Q', b, 16, len(b))
    struct.pack_into('<Q', b, 24, 0)
    struct.pack_into('<I', b, 56, 0x644d5241)

    page = 4096
    kernel = bytes(b)
    pad = (-len(kernel)) % page
    hdr = bytearray(page)
    hdr[0:8] = b'ANDROID!'
    struct.pack_into('<I', hdr, 8, len(kernel))
    struct.pack_into('<I', hdr, 12, 0x8000)
    struct.pack_into('<I', hdr, 16, 0)
    struct.pack_into('<I', hdr, 20, 0x01000000)
    struct.pack_into('<I', hdr, 24, 0)
    struct.pack_into('<I', hdr, 28, 0)
    struct.pack_into('<I', hdr, 32, 0x100)
    struct.pack_into('<I', hdr, 36, page)
    struct.pack_into('<I', hdr, 40, 0)
    prod = b'perseus'
    hdr[48:48+len(prod)] = prod
    cmd = b'console=null'
    hdr[64:64+len(cmd)] = cmd
    sha = hashlib.sha1()
    sha.update(kernel); sha.update(struct.pack('<I', len(kernel)))
    sha.update(struct.pack('<I', 0)); sha.update(struct.pack('<I', 0))
    sha.update(struct.pack('<I', 0)); sha.update(struct.pack('<I', 0))
    hdr[1600:1620] = sha.digest()
    struct.pack_into('<I', hdr, 1628, 0)
    img = bytes(hdr) + kernel + b'\x00' * pad
    Path('out').mkdir(exist_ok=True)
    Path('out/boot-bare.img').write_bytes(img)
    md5 = hashlib.md5(img).hexdigest()
    log('image size=' + str(len(img)) + ' md5=' + md5)
    Path('out/MANIFEST_BARE.txt').write_text('filesize=' + str(len(img)) + '\nmd5=' + md5 + '\n')

def main():
    ok = False
    try:
        build()
        log('STATUS: BARE IMAGE READY')
        ok = True
    except Exception:
        log(traceback.format_exc())
    Path('out').mkdir(exist_ok=True)
    Path('out/bare-build-log.txt').write_text('\n'.join(log_lines))
    r = subprocess.run(['bash','-c','git config user.name ci && git config user.email ci@local && git add -f out/ && git commit -m "bare build [skip ci]" && (git pull --rebase -q || true) && git push'], capture_output=True, text=True, timeout=600)
    print('push rc', r.returncode, r.stdout, r.stderr, flush=True)

if __name__ == '__main__':
    main()

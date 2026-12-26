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
    # ARM64 Image header patch
    struct.pack_into('<Q', b, 8, 0)              # text_offset = 0 (kernel_addr already base)
    struct.pack_into('<Q', b, 16, len(b))        # image_size
    struct.pack_into('<Q', b, 24, 0)             # flags
    struct.pack_into('<I', b, 56, 0x644d5241)    # ARMd magic

    # Android boot header v0
    page = 4096
    kernel = bytes(b)
    pad = (-len(kernel)) % page
    hdr = bytearray(page)
    hdr[0:8] = b'ANDROID!'
    struct.pack_into('<I', hdr, 8, len(kernel))
    struct.pack_into('<I', hdr, 12, 0x8000)      # kernel_addr (offset from DDR base 0x80000000)
    struct.pack_into('<I', hdr, 16, 0)           # ramdisk_size
    struct.pack_into('<I', hdr, 20, 0x01000000)
    struct.pack_into('<I', hdr, 24, 0)
    struct.pack_into('<I', hdr, 28, 0)
    struct.pack_into('<I', hdr, 32, 0x100)       # tags_addr
    struct.pack_into('<I', hdr, 36, page)
    struct.pack_into('<I', hdr, 40, 0)           # header_version = 0
    prod = b'perseus'
    hdr[48:48+len(prod)] = prod
    cmd = b'console=null'
    hdr[64:64+len(cmd)] = cmd
    sha = hashlib.sha1()
    sha.update(kernel); sha.update(struct.pack('<I', len(kernel)))
    sha.update(struct.pack('<I', 0)); sha.update(struct.pack('<I', 0))
    sha.update(struct.pack('<I', 0)); sha.update(struct.pack('<I', 0))
    hdr[1600:1620] = sha.digest()
    struct.pack_into('<I', hdr, 1628, 0)         # os_version
    img = bytes(hdr) + kernel + b'\x00' * pad
    Path('out').mkdir(exist_ok=True)
    Path('out/boot-bare.img').write_bytes(img)
    md5 = hashlib.md5(img).hexdigest()
    log(f'image size={len(img)} md5={md5}')
    Path('out/MANIFEST_BARE.txt').write_text(f'filesize={len(img)}\nmd5={md5}\n')

def main():
    try:
        build()
        log('STATUS: BARE IMAGE READY')
    except Exception:
        log(traceback.format_exc())
    Path('out').mkdir(exist_ok=True)
    Path('out/bare-build-log.txt').write_text('\n'.join(log_lines))
    subprocess.run(['bash','-c','git config user.name ci && git config user.email ci@local && git add -f out/boot-bare.img out/MANIFEST_BARE.txt out/bare-build-log.txt && git commit -m "bare build [skip ci]" && (git pull --rebase -q || true) && git push -q'], check=False, timeout=600)

if __name__ == '__main__':
    main()

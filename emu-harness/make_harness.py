#!/usr/bin/env python3
"""make_harness.py — build the META harness that runs conwy.app.elf 0x100a8f00.

Steps:
  1. Extract the two PT_LOAD segments of conwy.app.elf into seg0.bin / seg1.bin.
  2. Patch the internal allocator 0x1009191c in seg0 to jump to a local bump
     allocator (my_alloc @ 0x10a00100) and patch the memcpy GOT slot in the
     harness asm.
  3. Assemble blobs.s + harness.s with metag-linux-gnu-as and link with link3.ld.

Result: ./harness , run it with `qemu-meta harness`. It prints the derived key.

Requires binutils-metag-linux-gnu (e.g. in a Fedora container) and a built
qemu-meta (see ../FIRMWARE-RE-NOTES.md). The serial number is a compile-time
constant in harness.s (default 242091RE000108).
"""
import os
import struct
import subprocess
import shutil

HERE = os.path.dirname(os.path.abspath(__file__))
ELF = os.path.join(HERE, '..', 'conwy.app.elf')
AS = shutil.which('metag-linux-gnu-as') or 'metag-linux-gnu-as'
LD = shutil.which('metag-linux-gnu-ld') or 'metag-linux-gnu-ld'


def jump(off):
    return 0xac180000 | ((off & 0xffff) << 3) | 3   # JUMP A0.3,#off


def extract_and_patch():
    d = open(ELF, 'rb').read()
    e_phoff, = struct.unpack_from('<I', d, 0x1c)
    e_phnum, = struct.unpack_from('<H', d, 0x2a)
    loads = [struct.unpack_from('<IIIIII', d, e_phoff + i * 32) for i in range(e_phnum)]
    loads = [p for p in loads if p[0] == 1]
    seg0 = bytearray(d[loads[0][1]: loads[0][1] + loads[0][4]])
    seg1 = d[loads[1][1]: loads[1][1] + loads[1][4]]
    open(os.path.join(HERE, 'seg0.bin'), 'wb').write(seg0)
    open(os.path.join(HERE, 'seg1.bin'), 'wb').write(seg1)
    # patching of the allocator is done in build() (different target per harness)


def build():
    patch_malloc(0x100)   # derive harness: internal malloc -> my_alloc @0x10a00100
    subprocess.run([AS, '-o', 'blobs.o', 'blobs.s'], cwd=HERE, check=True)
    subprocess.run([AS, '-o', 'harness.o', 'harness.s'], cwd=HERE, check=True)
    subprocess.run([LD, '-T', 'link3.ld', '-o', 'harness', 'blobs.o', 'harness.o',
                    '-e', '_start'], cwd=HERE, check=True)
    print('built', os.path.join(HERE, 'harness'))
    # encrypt harness (needs malloc -> 0x10a00140, so re-patch seg0 first)
    patch_malloc(0x140)
    subprocess.run([AS, '-o', 'encrypt.o', 'encrypt.s'], cwd=HERE, check=True)
    subprocess.run([LD, '-T', 'link6.ld', '-o', 'enc2', 'blobs.o', 'encrypt.o',
                    '-e', '_start'], cwd=HERE, check=True)
    print('built', os.path.join(HERE, 'enc2'))
    patch_malloc(0x100)   # restore default for the derive harness


def patch_malloc(dest_off):
    d = open(ELF, 'rb').read()
    e_phoff, = struct.unpack_from('<I', d, 0x1c)
    e_phnum, = struct.unpack_from('<H', d, 0x2a)
    loads = [struct.unpack_from('<IIIIII', d, e_phoff + i * 32) for i in range(e_phnum)]
    loads = [p for p in loads if p[0] == 1]
    seg0 = bytearray(d[loads[0][1]: loads[0][1] + loads[0][4]])
    o = 0x1009191c - loads[0][2]
    struct.pack_into('<II', seg0, o, 0x10a08505, jump(dest_off))
    open(os.path.join(HERE, 'seg0.bin'), 'wb').write(seg0)


if __name__ == '__main__':
    extract_and_patch()
    build()

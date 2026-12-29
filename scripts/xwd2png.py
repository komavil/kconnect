#!/usr/bin/env python3
"""Convertit une capture xwd (TrueColor 24/32 bits, ZPixmap) en PNG, sans dépendance."""
import struct, sys, zlib

def main(src, dst):
    b = open(src, 'rb').read()
    h = struct.unpack('>25I', b[:100])
    hsize, w, hgt, bpl, ncolors = h[0], h[4], h[5], h[12], h[19]
    bpp = h[11]
    lsb = h[7] == 0  # byte_order
    off = hsize + ncolors * 12
    rows = []
    for y in range(hgt):
        line = b[off + y * bpl: off + (y + 1) * bpl]  # 4 octets par pixel (bpl / largeur)
        out = bytearray([0])
        for x in range(w):
            px = line[x * 4: x * 4 + 4]
            if lsb:
                out += bytes((px[2], px[1], px[0]))
            else:
                out += bytes((px[1], px[2], px[3]))
        rows.append(bytes(out))
    raw = b''.join(rows)
    def chunk(t, d):
        c = struct.pack('>I', len(d)) + t + d
        return c + struct.pack('>I', zlib.crc32(t + d) & 0xffffffff)
    png = b'\x89PNG\r\n\x1a\n' + chunk(b'IHDR', struct.pack('>IIBBBBB', w, hgt, 8, 2, 0, 0, 0)) + chunk(b'IDAT', zlib.compress(raw, 6)) + chunk(b'IEND', b'')
    open(dst, 'wb').write(png)

if __name__ == '__main__':
    main(sys.argv[1], sys.argv[2])

"""Generate deterministic public Keccak and SHA-3 reference vectors.
FIPS 202 sections 3 and 4. Independent lane-indexed implementation.
SHA3-128 is a QSC extension (rate 168 bytes, domain 0x06, 16-byte output).
"""
import hashlib
import random
import struct
from pathlib import Path

MASK = (1 << 64) - 1
RC = (0x1,0x8082,0x800000000000808a,0x8000000080008000,
      0x808b,0x80000001,0x8000000080008081,0x8000000000008009,
      0x8a,0x88,0x80008009,0x8000000a,0x8000808b,
      0x800000000000008b,0x8000000000008089,0x8000000000008003,
      0x8000000000008002,0x8000000000000080,0x800a,
      0x800000008000000a,0x8000000080008081,0x8000000000008080,
      0x80000001,0x8000000080008008)
ROT = (0,1,62,28,27,36,44,6,55,20,3,10,43,25,39,41,45,15,21,8,18,2,61,56,14)
LENGTHS = (0,1,2,31,32,71,72,73,135,136,137,167,168,169,255,256,257,335,336,337,1024,4097)


def rol(v, n):
    return ((v << n) | (v >> (64-n))) & MASK


def permute(a):
    a = list(a)
    for rc in RC:
        c = [a[x]^a[x+5]^a[x+10]^a[x+15]^a[x+20] for x in range(5)]
        b = [0]*25
        for y in range(5):
            for x in range(5):
                i = x+5*y
                a[i] ^= c[(x-1)%5]^rol(c[(x+1)%5],1)
                b[y+5*((2*x+3*y)%5)] = rol(a[i],ROT[i])
        for y in range(5):
            for x in range(5):
                a[x+5*y] = b[x+5*y]^((~b[(x+1)%5+5*y])&b[(x+2)%5+5*y])
        a[0] ^= rc
    return a


def digest(msg, rate, size):
    p = bytearray(msg)
    p.append(6)
    p.extend(bytes((-len(p)) % rate))
    p[-1] |= 128
    a = [0]*25
    for pos in range(0,len(p),rate):
        for i in range(rate//8):
            a[i] ^= int.from_bytes(p[pos+8*i:pos+8*i+8],'little')
        a = permute(a)
    return struct.pack('<25Q',*a)[:size]


def main():
    rng = random.Random(20261208)
    states = [[0]*25,[MASK]*25]+[[rng.getrandbits(64) for _ in range(25)] for _ in range(32)]
    assert permute(states[0])[0] == 0xf1258f7940e1dde7
    Path('permutation.bin').write_bytes(b''.join(struct.pack('<50Q',*(a+permute(a))) for a in states))
    for bits,rate in ((128,168),(256,136),(512,72)):
        outputs = []
        for n in LENGTHS:
            msg = bytes((j*29+n*17+(j>>3))&255 for j in range(n))
            out = digest(msg,rate,bits//8)
            if bits == 256:
                assert out == hashlib.sha3_256(msg).digest()
            elif bits == 512:
                assert out == hashlib.sha3_512(msg).digest()
            outputs.append(out)
        Path(f'sha{bits}.bin').write_bytes(b''.join(outputs))


if __name__ == '__main__':
    main()

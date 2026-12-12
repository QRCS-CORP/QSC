"""Independent public-fixture reference for RCS; reuses the QSA-01E
lane-oriented Keccak permutation, not the production library.
One-shot authenticated records; frozen QSCTest vectors additionally cover chaining.
"""
import hashlib
import random
import struct
import sys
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



def left(n):
    w=max(1,(n.bit_length()+7)//8)
    return bytes([w])+n.to_bytes(w,"big")

def right(n):
    w=max(1,(n.bit_length()+7)//8)
    return n.to_bytes(w,"big")+bytes([w])

def enc(s):
    return left(8*len(s))+s

def pad(s,r):
    s=left(r)+s
    return s+bytes((-len(s))%r)

def sponge(data,r,n,domain=4):
    data=bytearray(data)+bytes([domain])
    data.extend(bytes((-len(data))%r))
    data[-1]|=128
    a=[0]*25
    for i in range(0,len(data),r):
        for j in range(0,r,8):
            a[j//8]^=int.from_bytes(data[i+j:i+j+8],"little")
        a=permute(a)
    out=bytearray()
    while len(out)<n:
        out.extend(struct.pack("<25Q",*a)[:r])
        if len(out)<n:
            a=permute(a)
    return bytes(out[:n])

def mul(a,b):
    c=0
    for _ in range(8):
        if b&1:
            c^=a
        a=((a<<1)^ (0x11b if a&128 else 0))&255
        b>>=1
    return c

def inv(a):
    if not a:
        return 0
    v=1
    for _ in range(254):
        v=mul(v,a)
    return v

def sub(a):
    x=inv(a)
    return x^((x<<1|x>>7)&255)^((x<<2|x>>6)&255)^((x<<3|x>>5)&255)^((x<<4|x>>4)&255)^0x63

SBOX=tuple(sub(i) for i in range(256))
MIX=((2,3,1,1),(1,2,3,1),(1,1,2,3),(3,1,1,2))

def block(b,keys,rounds):
    s=[x^y for x,y in zip(b,keys[:32])]
    for rnd in range(1,rounds+1):
        s=[SBOX[s[4*((c+(0,1,3,4)[r])%8)+r]] for c in range(8) for r in range(4)]
        if rnd!=rounds:
            t=[]
            for c in range(8):
                a=s[4*c:4*c+4]
                t.extend(mul(row[0],a[0])^mul(row[1],a[1])^mul(row[2],a[2])^mul(row[3],a[3]) for row in MIX)
            s=t
        s=[x^y for x,y in zip(s,keys[32*rnd:32*(rnd+1)])]
    return bytes(s)

def encrypt(key,nonce,info,aad,msg,rounds):
    k=len(key)
    rate=136 if k==32 else 72
    name=b"\x01"+bytes(8)+bytes([1 if k==32 else 2])+ (b"RCSK256" if k==32 else b"RCSK512")
    size=32*(rounds+1)
    offset=((size+rate-1)//rate)*rate
    material=sponge(pad(enc(name)+enc(info),rate)+key,rate,offset+k)
    keys=material[:size]
    mac=material[offset:offset+k]
    ctr=int.from_bytes(nonce,"little")
    out=bytearray()
    for i in range(0,len(msg),32):
        out.extend(x^y for x,y in zip(msg[i:i+32],block(ctr.to_bytes(32,"little"),keys,rounds)))
        ctr+=1
    framing=(aad+len(aad).to_bytes(4,"little") if aad else b"")+nonce+out+(41+len(msg)).to_bytes(8,"little")
    tag=sponge(pad(enc(b"KMAC")+enc(b""),rate)+pad(enc(mac),rate)+framing+right(k*8),rate,k)
    return bytes(out)+tag

def main():
    profile=sys.argv[1]
    assert profile in ("default","extended")
    assert SBOX[:4]==(0x63,0x7c,0x77,0x7b)
    assert sponge(b"abc",136,32,6)==hashlib.sha3_256(b"abc").digest()
    rng=random.Random(20261211)
    lengths=(0,1,15,16,31,32,33,63,64,65,95,96,97,127,128,129,255,256,257,511,512,513,1023,1024,1025,4095,4096,4097)
    count=0
    with Path("fixtures.bin").open("wb") as f:
        for k in (32,64):
            rounds=(14 if k==32 else 21) if profile=="default" else (22 if k==32 else 30)
            for i,n in enumerate(lengths):
                key=rng.randbytes(k)
                nonce=rng.randbytes(32)
                info=rng.randbytes((0,1,13,31,32,71,72,135,136)[i%9])
                aad=rng.randbytes((0,1,7,31,32,71,72,135,136,137)[i%10])
                msg=rng.randbytes(n)
                out=encrypt(key,nonce,info,aad,msg,rounds)
                f.write(struct.pack("<4H",k,len(info),len(aad),n)+key+nonce+info+aad+msg+out)
                count+=1
    print("REFERENCE_RECORDS",count,flush=True)

if __name__=="__main__":
    main()

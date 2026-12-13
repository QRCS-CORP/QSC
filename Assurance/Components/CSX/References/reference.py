"""Independent word-oriented CSX reference, public synthetic fixtures only.
Uses the independent QSA-04 lane-oriented Keccak helpers.
Historical frozen QSCTest records are retained separately from generated fixtures.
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


RATE=72
INFO=b"CSX512 KMAC authentication ver. 1c CEX++ library"
ROTATIONS=((38,19,10,55),(33,4,51,13),(16,34,56,51),(4,53,42,41),
           (34,41,59,17),(23,31,37,20),(31,44,47,46),(12,47,44,30))
GROUPS=((0,4,8,12),(1,5,9,13),(2,6,10,14),(3,7,11,15),
        (0,5,10,15),(1,6,11,12),(2,7,8,13),(3,4,9,14))
LENGTHS=(1,2,15,16,31,32,63,64,65,71,72,73,127,128,129,255,256,257,511,512,513,1023,1024,1025,2047,2048,2049,4097)
KAT_KEY=bytes.fromhex("0053A6F94C9FF24598EB3E91E4378ADD3083D6297CCF2275C81B6EC11467BA0D0558ABFE51A4F74A9DF04396E93C8FE23588DB2E81D4277ACD2073C6196CBF12")
KAT_NONCE=bytes.fromhex("000102030405060708090A0B0C0D0E0F")
KATS={20:[bytes.fromhex("443D22476DB4267FFEF88BF1E49FD46792EEE75CF7EF13B839817882B6F3941DEF1808E1AF3BDD2726693CE4DBF66CC84BACCAFD288557DBAC2CCA1C5CF5F4B2CF0F7237A462EDEB45B256AE383FDAEE7170C67CE915FC158F88A196B7BA4919BE519C1ECCA65FDC7CD391C3AD92A0776A7D0994A6F299C299EA7882A9F3C65418814858935E3E7F214A3BC369C3279A473A3E11ADD60264EEC5489EED77B4F6E19443751D1290953D5A8F9D7923517FC991E1ADE5B4FD2FADF47C71E4296A85"),bytes.fromhex("E72FD8AF9FCE8CACADFE43B8256786FD8E60C98C0C2E8554472BFE875E27DB5BE2087240AC6CA8409B6078128DF02C49176DA411B9E0CE4D6C42448828F8A12DB0B88D0583936626FAA156EC6783DC9258980DB450F5B61BB63D07B31450501A92F5F03F9261AC1F98D3ED48C5CE076B9C73DAF4DB05F3DBE2F0A527BA1897311C67F48DC72E40EBFE566ED8E02B39A314B2C869CA3773B87941827012493238ACB3C70C88708EF6E107F0B8FFFA11C3E2C3F05B2EB3C9C53E8F03C24EA37AE3")],
      40:[bytes.fromhex("F726CF4BECEBDFDE9275C54B5284D0CDEEF158D8E146C027B731B6EF852C008F842B15CD0DCF168F93C9DE6B41DEE964D62777AA999E44C6CFD903E65E0096EFA271F75C45FE13CE879973C85934D0B43B49BC0ED71AD1E72A9425D2FCDA45FD1A56CE66B25EA602D9F99BDE6909F7D73C68B8A52870577D30F0C0E4D02DE2E52EC8B5F4E79AD2F7A86140499FB479E9BD0EEB065E91E4F7F53953E970AA13DC96172F398E598FF7169C41A8D8E51FAF297004B2B1F242706EE34680CF9A9F9A"),bytes.fromhex("379E86BCE2F0BE6DF0BAA8FEC403C6A7244B21D1D5B9193FCE79510FF2633893F58D57DABBEF0424E1E8D5ED7B485EB7381CC7235350220CA03F1D107A102BD35FAB74869AB656D35E0F40950E1564DBDC37ECFD6C50BEE201BFA0F953AEC0A29B063993F5D019CDDE4A8AA02D440C19A4A08AD7A0CD3F2FDFEF61D0383314B5FCDFC3F96D8A40E41B35A35D4E2AFB81E0C054BA4DBC7FC183DA37E45ADA60F8F77303C276C7E3A33327EB5E481E4A8886E2E76100434D92384943C7D648C0A5")]}

def quarter(s,indices,rotations):
    a,b,c,d=indices
    p,q,r,t=rotations
    s[a]=(s[a]+s[b])&MASK
    s[d]=rol(s[d]^s[a],p)
    s[c]=(s[c]+s[d])&MASK
    s[b]=rol(s[b]^s[c],q)
    s[a]=(s[a]+s[b])&MASK
    s[d]=rol(s[d]^s[a],r)
    s[c]=(s[c]+s[d])&MASK
    s[b]=rol(s[b]^s[c],t)

def permute_csx(words,rounds):
    s=list(words)
    for _ in range(rounds//2):
        for indices,rotations in zip(GROUPS,ROTATIONS):
            quarter(s,indices,rotations)
    return s

def block(words,rounds):
    return struct.pack("<16Q",*((x+y)&MASK for x,y in zip(permute_csx(words,rounds),words)))

class Mac:
    def __init__(self,key):
        self.a=[0]*25
        self.pending=b""
        self.update(pad(enc(b"KMAC")+enc(b""),RATE)+pad(enc(key),RATE))

    def absorb(self,data):
        for i in range(0,RATE,8):
            self.a[i//8]^=int.from_bytes(data[i:i+8],"little")
        self.a=permute(self.a)

    def update(self,data):
        self.pending+=data
        while len(self.pending)>=RATE:
            self.absorb(self.pending[:RATE])
            self.pending=self.pending[RATE:]

    def finish(self):
        data=self.pending+right(512)+b"\x04"
        data=bytearray(data+bytes((-len(data))%RATE))
        data[-1]|=128
        for i in range(0,len(data),RATE):
            self.absorb(data[i:i+RATE])
        self.pending=b""
        return struct.pack("<25Q",*self.a)[:64]

class CSX:
    def __init__(self,key,nonce,info,rounds):
        name=info[:14].ljust(14,b"\0") if info else b"CSX512-KMAC512"
        material=sponge(pad(enc(name)+enc(b""),RATE)+key,RATE,136)
        self.key=material[:64]
        self.mac=Mac(material[72:136])
        self.nonce=int.from_bytes(nonce,"little")
        self.total=0
        self.rounds=rounds

    def encrypt(self,aad,msg,final=True):
        if aad:
            self.mac.update(aad+len(aad).to_bytes(4,"little"))
        self.mac.update(self.nonce.to_bytes(16,"little"))
        out=bytearray()
        for i in range(0,len(msg),128):
            words=struct.unpack("<16Q",self.key+INFO[:32]+self.nonce.to_bytes(16,"little")+INFO[32:])
            out.extend(x^y for x,y in zip(msg[i:i+128],block(words,self.rounds)))
            self.nonce+=1
        self.total+=len(msg)
        self.mac.update(out)
        if final:
            self.mac.update(self.total.to_bytes(8,"little"))
            out.extend(self.mac.finish())
        return bytes(out)

def main():
    profile=sys.argv[1]
    assert profile in ("default","extended")
    rounds=20 if profile=="default" else 40
    assert len(INFO)==48
    assert sponge(b"abc",136,32,6)==hashlib.sha3_256(b"abc").digest()
    kat=CSX(KAT_KEY,KAT_NONCE,b"",rounds)
    for expected in KATS[rounds]:
        assert kat.encrypt(bytes([1])*20,bytes(128))==expected,"Independent frozen chained KAT mismatch"
    Path("kat.bin").write_bytes(KAT_KEY+KAT_NONCE+b"".join(KATS[rounds]))
    rng=random.Random(20261212)
    with Path("fixtures.bin").open("wb") as f:
        for i,n in enumerate(LENGTHS):
            key=rng.randbytes(64)
            nonce=rng.randbytes(16)
            if i%3==0:
                nonce=(2**64-3).to_bytes(8,"little")+bytes(8)
            info=rng.randbytes((0,1,13,14,15,48,72)[i%7])
            aad=rng.randbytes((0,1,7,31,63,71,72,73,137)[i%9])
            msg=rng.randbytes(n)
            out=CSX(key,nonce,info,rounds).encrypt(aad,msg)
            f.write(struct.pack("<3H",len(info),len(aad),n)+key+nonce+info+aad+msg+out)
    print("REFERENCE_RECORDS",len(LENGTHS))
    print("FROZEN_CHAINED_KATS",2)

if __name__=="__main__":
    main()

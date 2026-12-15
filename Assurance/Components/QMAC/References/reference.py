"""QSA-05C independent synthetic fixtures; integer polynomial oracle and PyCryptodome cSHAKE256."""
import hashlib
import json
import struct
import sys
from pathlib import Path
import Crypto
from Crypto.Hash import cSHAKE256

MOD = (1 << 256) | (1 << 10) | (1 << 5) | (1 << 2) | 1

def reduce_poly(p):
    while p.bit_length() > 256:
        p ^= MOD << (p.bit_length() - 257)
    return p

def multiply(a, b):
    p = 0
    while b:
        if b & 1:
            p ^= a
        a <<= 1
        b >>= 1
    return reduce_poly(p)

def tag(key, nonce, info, message):
    material = cSHAKE256._new(key, info, nonce).read(64)
    h, f = (int.from_bytes(material[i:i+32], 'little') for i in (0, 32))
    framed = message + b'\x80' + bytes((-len(message)-1) % 32)
    framed += len(message).to_bytes(8, 'little') + bytes(23) + b'\x01'
    y = 0
    for i in range(0, len(framed), 32):
        y = multiply(y ^ int.from_bytes(framed[i:i+32], 'little'), h)
    return (y ^ f).to_bytes(32, 'little')

def fixture(label, n):
    return hashlib.shake_256(('QSA-05C/'+label).encode()).digest(n)

def main():
    out = Path(sys.argv[1]); out.mkdir(parents=True, exist_ok=True)
    if Crypto.__version__ != '3.23.0':
        raise RuntimeError('Unexpected oracle version '+Crypto.__version__)
    if cSHAKE256._new(b'abc', b'', b'').read(64) != hashlib.shake_256(b'abc').digest(64):
        raise RuntimeError('SHAKE256 cross-check mismatch')
    msg1 = bytes.fromhex('48656C6C6F20776F726C642148656C6C6F20776F726C642148656C6C6F20')
    msg2 = bytes(64)+b'\x01'
    msg3 = bytes.fromhex('746869732069732033322D62797465206B657920666F7220506F6C7931333035642062792074686520436F6E7472696275746F7220666F72207075626C69C1A1')
    # Preserve the repository's zero-initialized key arrays and exact decoded lengths.
    keys = [bytes.fromhex(x).ljust(32,b'\x00') for x in (
        '85D6BE7857556D337F4452FE42D506A80103808AFB0DB2FD4ABFF6AF4149F51B',
        '746869732069732033322D62797465206B657920666F7220506F6C7931333035',
        '1000000000000000000000000000000000000000000000000000000000000000',
        '0000000000000000000000000000000036E5F6B5C5E06070F0EFCA96227A863E')]
    expected = ['df879fbc8d1932c5410dfea3cd9be2e1ed7cdaa46825f78e2f7d64ddff26ccbe',
        '749a5e15ef4253f5469ec76206848327b80fd59dec9554d08b77d6d44d88ae92',
        'b47d623eeafbb315fe6a943f53ab8c02623e52eb1bf9ebe9cafab53ebf4b8510',
        'b533949be4c71a2cac2358d6b35c944aa16bb0362c3f2d8ddf89d41361b815c4']
    records = [(keys[i], bytes(31)+b'\x01' if i==3 else b'', b'', m) for i,m in enumerate((msg1,msg1,msg2,msg3))]
    for i,rec in enumerate(records):
        if tag(*rec).hex() != expected[i]:
            raise RuntimeError(f'Frozen QMAC vector {i} mismatch: {tag(*rec).hex()}')
    for k in (16,32,64):
        for n in (0,1,15,16,31,32,33,63,64,65,135,136,137,257,513):
            label = f'{k}/{n}'
            records.append((fixture(label+'/key',k),fixture(label+'/nonce',32),fixture(label+'/info',(n%5)*7),fixture(label+'/message',n)))
    metadata = []
    with (out/'tags.bin').open('wb') as f:
        f.write(struct.pack('<I',len(records)))
        for i,(key,nonce,info,msg) in enumerate(records):
            answer = tag(key,nonce,info,msg)
            f.write(struct.pack('<BBBH',len(key),len(nonce),len(info),len(msg))+key+nonce+info+msg+answer)
            metadata.append(dict(id=i,key=key.hex(),nonce=nonce.hex(),info=info.hex(),message=msg.hex(),tag=answer.hex(),frozen=i<4))
    pairs = [(1<<min(d,255),1<<(d-min(d,255))) for d in range(511)]
    for i in range(128):
        b = fixture(f'field/{i}',64)
        pairs.append((int.from_bytes(b[:32],'little'),int.from_bytes(b[32:],'little')))
    pairs.extend([(0, (1<<256)-1),((1<<256)-1,0)])
    with (out/'field.bin').open('wb') as f:
        f.write(struct.pack('<I',len(pairs)))
        for a,b in pairs:
            f.write(b''.join(x.to_bytes(32,'little') for x in (a,b,multiply(a,b))))
    (out/'reference.json').write_text(json.dumps(dict(oracle='PyCryptodome '+Crypto.__version__+'; independent Python GF(2) arithmetic',frozen_kats=4,field_records=len(pairs),tag_records=metadata),indent=2)+'\n')
    print(f'QMAC independent reference: {len(records)} tags, {len(pairs)} field products')

if __name__ == '__main__':
    main()

"""Independent SCB sequence oracle: PyCryptodome Keccak and hashlib SHA3.
Public synthetic input only. No QSC code or output used to derive fixtures.
"""
import hashlib
import json
import struct
import sys
from pathlib import Path
import Crypto
from Crypto.Hash.cSHAKE128 import cSHAKE_XOF

NAME = b'SCB v1.d'
LINE = 64
L2 = 256 * 1024
MIB = 1024 * 1024


def xof(key, rate, outlen, name=b'', custom=b''):
    # Generic cSHAKE core with capacity in bits; empty name/custom selects SHAKE.
    return cSHAKE_XOF(key, custom, (200-rate)*8, name).read(outlen)


def sha(klen, data=b''):
    return (hashlib.sha3_256 if klen == 32 else hashlib.sha3_512)(data)


def generate(key, cpu, mem, outlen):
    rate = 200 - 2*len(key)
    size = MIB*mem
    lines = size//LINE
    lanes = size//L2
    rows = lines//lanes
    buf = bytearray(size)
    for _ in range(cpu):
        h = sha(len(key), key)
        stream = xof(key, rate, lines*rate)
        for i in range(lines):
            index = i//lanes + (i % lanes)*rows
            buf[index*LINE:(index+1)*LINE] = stream[i*rate:i*rate+LINE]
            h.update(struct.pack('<QQ', i, index))
            if (i+1) % (L2//LINE) == 0:
                h.update(buf)
        key = h.digest()
    return key, xof(key, rate, outlen)


def main():
    if Crypto.__version__ != '3.23.0':
        raise RuntimeError('Unexpected independent oracle version: '+Crypto.__version__)
    out = Path(sys.argv[1])
    out.mkdir(parents=True, exist_ok=True)
    if xof(b'abc', 136, 200) != hashlib.shake_256(b'abc').digest(200):
        raise RuntimeError('Standard SHAKE256 oracle cross-check failed')
    vectors = [
        (bytes(range(16))*2, '8dfd94a8f690dd9f7fa9818088050a256fd6b1dee9f3af7cc03993683d541824'),
        (bytes(range(16))*2+bytes(range(16,48)), 'e035e46c1be6c3bc4f91f2b4b983b191486884eb3ef65a501064fa4016e84e7eb7b5ab4bff88589933377b43aaa2709f2d8491826fecc4dd79110275ef6863a6')]
    for seed, expected in vectors:
        rate = 200-2*len(seed)
        _, value = generate(xof(seed,rate,len(seed),NAME),1,1,len(seed))
        if value.hex() != expected:
            raise RuntimeError(f'Independent frozen SCB-{len(seed)*8} vector mismatch: {value.hex()}')
    metadata = []
    with (out/'fixtures.bin').open('wb') as f:
        for klen in (32, 64):
            rate = 200-2*klen
            for n, length in enumerate((1,rate-1,rate,rate+1,2*rate+1)):
                seed = bytes((i*17+n*31+klen)&255 for i in range(klen))
                info = bytes((i*3+n)&255 for i in range((0,1,7,16,32)[n]))
                update = bytes((i*11+n)&255 for i in range(17))
                cpu, mem = ((1,1),(1,1),(2,1),(1,2),(2,2))[n]
                initial = xof(seed,rate,klen,NAME,info)
                firstkey, first = generate(initial,cpu,mem,length)
                updated = sha(klen,firstkey+update).digest()
                finalkey, second = generate(updated,cpu,mem,length)
                f.write(struct.pack('<BBBBH',klen,len(info),cpu,mem,length)+seed+info+update+initial+firstkey+updated+finalkey+first+second)
                metadata.append(dict(seed_bytes=klen, rate=rate, personalization_bytes=len(info), cpu=cpu, memory_mib=mem, output_bytes=length, initial_key=initial.hex(), first_key=firstkey.hex(), updated_key=updated.hex(), final_key=finalkey.hex(), first=first.hex(), second=second.hex()))
    (out/'reference.json').write_text(json.dumps(dict(oracle='PyCryptodome '+Crypto.__version__+'; hashlib SHA3', frozen_kats=2, standard_shake_crosscheck=True, records=metadata),indent=2)+'\n')
    print('Independent oracle checks: SHAKE256 and 2 frozen SCB vectors; 10 sequence records')


if __name__ == '__main__':
    main()

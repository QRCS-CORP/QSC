"""Independent SP 800-185 byte-oriented cSHAKE and QSC direct-state update vectors."""
import hashlib
import struct
import sys
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "SHA3/References"))
from generate import permute

MAX_OUTPUT = 513

def left(value):
    n = max(1, (value.bit_length()+7)//8)
    return bytes([n])+value.to_bytes(n,"big")

def prefix(name,custom,rate):
    data = left(rate)+left(8*len(name))+name+left(8*len(custom))+custom
    return data+bytes((-len(data))%rate)

def xor_block(state,block):
    for i in range(0,len(block),8):
        state[i//8] ^= int.from_bytes(block[i:i+8],"little")

def initial(message,name,custom,rate):
    data = bytearray(prefix(name,custom,rate) if name or custom else b"")
    data.extend(message)
    data.append(4 if name or custom else 31)
    data.extend(bytes((-len(data))%rate))
    data[-1] |= 128
    state = [0]*25
    for i in range(0,len(data),rate):
        xor_block(state,data[i:i+rate])
        if i+rate<len(data):
            state = permute(state)
    return state

def squeeze(state,rate,size):
    out = bytearray()
    while len(out)<size:
        state = permute(state)
        out.extend(struct.pack("<25Q",*state)[:rate])
    return bytes(out[:size])

def direct_update(state,data,rate):
    for i in range(0,len(data),rate):
        xor_block(state,data[i:i+rate])
        state = permute(state)
    return state

def fixture(n,tag):
    return bytes((j*29+n*17+(j>>3)+tag*43)&255 for j in range(n))

def lengths(r):
    return (0,1,7,8,r-1,r,r+1,255,256,257,2*r-1,2*r,2*r+1,1024)

def domains(r):
    # Exact bytepad boundaries (left(rate), two encoded lengths), bit-length
    # encoding transitions at 31/32 and 8191/8192 bytes, empty/name/custom/both.
    return ((0,0),(0,1),(1,0),(1,1),(31,32),(32,31),
            (0,r-8),(0,r-7),(0,r-6),(r-8,0),(r-7,0),(r-6,0),
            (r-1,r+1),(r,r),(r+1,r-1),(255,257),(8191,8192),(8192,8191))

def main():
    # NIST cSHAKE sample 1 and sample 3.
    message = bytes(range(4))
    custom = b"Email Signature"
    assert squeeze(initial(message,b"",custom,168),168,32).hex() == "c1c36925b6409a04f1b504fcbca9d82b4017277cb5ed2b2065fc1d3814d5aaf5"
    assert squeeze(initial(message,b"",custom,136),136,64).hex() == "d008828e2b80ac9d2218ffee1d070c48b8e4c87bff32c9699d5b6896eee0edd164020e2be0560858d9c00c037e34a96937c561a74c412bb4c746469527281c8c"
    for bits,r in ((128,168),(256,136),(512,72)):
        with Path(f"cshake{bits}.bin").open("wb") as f:
            for n in lengths(r):
                message = fixture(n,0)
                for nl,sl in domains(r):
                    state = initial(message,fixture(nl,1),fixture(sl,2),r)
                    output = squeeze(state,r,MAX_OUTPUT)
                    if nl==sl==0 and bits in (128,256):
                        h = hashlib.shake_128 if bits==128 else hashlib.shake_256
                        assert output == h(message).digest(MAX_OUTPUT)
                    f.write(output)
        with Path(f"cshake{bits}_update.bin").open("wb") as f:
            for n in lengths(r):
                state = initial(fixture(17,0),fixture(5,1),fixture(11,2),r)
                f.write(squeeze(direct_update(state,fixture(n,3),r),r,3*r))

if __name__ == "__main__":
    main()

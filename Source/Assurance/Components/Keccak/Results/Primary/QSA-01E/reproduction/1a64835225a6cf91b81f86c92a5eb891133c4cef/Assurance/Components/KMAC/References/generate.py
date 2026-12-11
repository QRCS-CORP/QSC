"""Independent SP 800-185 KMAC/KMACXOF reference vectors (byte strings)."""
import struct
import sys
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "SHA3/References"))
from generate import permute

MAX_OUTPUT = 513

def left(value):
    n = max(1,(value.bit_length()+7)//8)
    return bytes([n])+value.to_bytes(n,"big")

def right(value):
    n = max(1,(value.bit_length()+7)//8)
    return value.to_bytes(n,"big")+bytes([n])

def encode(data):
    return left(8*len(data))+data

def bytepad(data,rate):
    result = left(rate)+data
    return result+bytes((-len(result))%rate)

def absorb(state,block):
    for i in range(0,len(block),8):
        state[i//8] ^= int.from_bytes(block[i:i+8],"little")
    return permute(state)

def prepare(message,key,custom,rate):
    data = bytepad(encode(b"KMAC")+encode(custom),rate)+bytepad(encode(key),rate)+message
    state = [0]*25
    end = len(data)//rate*rate
    for pos in range(0,end,rate):
        state = absorb(state,data[pos:pos+rate])
    return state,data[end:]

def finish(prepared,rate,size,xof=False):
    state,tail = prepared
    state = list(state)
    data = bytearray(tail+right(0 if xof else 8*size))
    data.append(4)
    data.extend(bytes((-len(data))%rate))
    data[-1] |= 128
    for pos in range(0,len(data),rate):
        state = absorb(state,data[pos:pos+rate])
    output = bytearray()
    while len(output)<size:
        output.extend(struct.pack("<25Q",*state)[:rate])
        if len(output)<size:
            state = permute(state)
    return bytes(output[:size])

def fixture(n,tag,lane):
    return bytes((j*29+n*17+(j>>3)+tag*43+lane*61)&255 for j in range(n))

def cases(r):
    return ((0,0,0),
            (1,1,0),
            (7,7,1),
            (8,8,7),
            (31,31,31),
            (32,32,32),
            (r-4,32,0),
            (r-3,32,0),
            (r-2,32,0),
            (r-1,32,0),
            (r,32,0),
            (r+1,32,0),
            (2*r-1,64,11),
            (2*r,64,11),
            (2*r+1,64,11),
            (17,r-6,0),
            (17,r-5,0),
            (17,r-4,0),
            (17,32,r-12),
            (17,32,r-11),
            (17,32,r-10),
            (255,255,255),
            (256,256,256),
            (257,257,257),
            (1024,r+1,r+1),
            (17,8191,1),
            (17,8192,1),
            (17,32,8192))

def lengths(r):
    return (0,1,7,8,31,32,r-1,r,r+1,2*r+1,513)

def main():
    # NIST KMAC samples 1 and 4.
    key = bytes(range(0x40,0x60))
    message = bytes(range(4))
    assert finish(prepare(message,key,b"",168),168,32).hex() == "e5780b0d3ea6f7d3a429c5706aa43a00fadbd7d49628839e3187243f456ee14e"
    assert finish(prepare(message,key,b"My Tagged Application",136),136,64).hex() == "20c570c31346f703c9ac36c61c03cb64c3970d0cfc787e9b79599d273a68d2f7f69d4cc3de9d104a351689f27cf6f5951f0103f33f4f24871024d9c27773a8dd"
    for bits,r in ((128,168),(256,136),(512,72)):
        with Path(f"kmac{bits}.bin").open("wb") as f:
            for ml,kl,sl in cases(r):
                states = [prepare(fixture(ml,0,lane),fixture(kl,1,lane),fixture(sl,2,lane),r) for lane in range(8)]
                f.write(finish(states[0],r,MAX_OUTPUT,True))
                for size in lengths(r):
                    for state in states:
                        f.write(finish(state,r,size))
        print(f"KMAC{bits}: {len(cases(r))} fixture rows; {len(lengths(r))} output lengths",flush=True)

if __name__ == "__main__":
    main()

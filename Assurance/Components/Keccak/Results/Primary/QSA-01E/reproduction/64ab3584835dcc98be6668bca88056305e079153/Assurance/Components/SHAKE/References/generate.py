"""SHAKE public reference vectors using the qualified independent Keccak permutation."""
import hashlib
import struct
import sys
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "SHA3/References"))
from generate import permute

MAX_OUTPUT = 513

def lengths(rate):
    return (0,1,7,8,rate-1,rate,rate+1,255,256,257,2*rate-1,2*rate,2*rate+1,1024)

def shake(message, rate, size):
    padded = bytearray(message)
    padded.append(0x1f)
    padded.extend(bytes((-len(padded)) % rate))
    padded[-1] |= 128
    state = [0]*25
    for pos in range(0,len(padded),rate):
        for i in range(rate//8):
            state[i] ^= int.from_bytes(padded[pos+8*i:pos+8*i+8], "little")
        state = permute(state)
    output = bytearray()
    while len(output) < size:
        output.extend(struct.pack("<25Q", *state)[:rate])
        if len(output) < size:
            state = permute(state)
    return bytes(output[:size])

def main():
    for bits,rate in ((128,168),(256,136),(512,72)):
        with Path(f"shake{bits}.bin").open("wb") as file:
            for n in lengths(rate):
                for lane in range(8):
                    msg = bytes((j*29+n*17+(j>>3)+lane*43)&255 for j in range(n))
                    out = shake(msg,rate,MAX_OUTPUT)
                    if bits == 128:
                        assert out == hashlib.shake_128(msg).digest(MAX_OUTPUT)
                    elif bits == 256:
                        assert out == hashlib.shake_256(msg).digest(MAX_OUTPUT)
                    file.write(out)

if __name__ == "__main__":
    main()

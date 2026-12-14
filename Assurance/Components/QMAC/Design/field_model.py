"""Public finite-field parameter verification; no key or production message input."""
import json
import sys
from pathlib import Path

P = (1 << 256) | 0x425

def rem(a,b):
    while a and a.bit_length() >= b.bit_length():
        a ^= b << (a.bit_length()-b.bit_length())
    return a

def gcd(a,b):
    while b:
        a,b=b,rem(a,b)
    return a

def square(a):
    return rem(sum(1 << (2*i) for i in range(a.bit_length()) if (a>>i)&1),P)

def fold(a):
    mask=(1<<256)-1
    for _ in range(2):
        hi=a>>256
        a=(a&mask)^hi^(hi<<2)^(hi<<5)^(hi<<10)
    return a

def main():
    x=2
    z=x
    middle=None
    for i in range(1,257):
        z=square(z)
        if i==128:
            middle=gcd(z^x,P)
    irreducible=middle==1 and z==x
    basis=all(fold(1<<i)==rem(1<<i,P) for i in range(512))
    out=Path(sys.argv[1]);out.mkdir(parents=True,exist_ok=True)
    (out/'field-model.json').write_text(json.dumps(dict(modulus=hex(P),rabin_irreducible=irreducible,gcd_at_128=hex(middle),frobenius_256=hex(z),linear_reduction_basis_512=basis,scope='Mathematical polynomial and fold model; separate from compiled implementation'),indent=2)+'\n')
    print('Rabin irreducibility:',irreducible,'linear reduction basis:',basis)
    return 0 if irreducible and basis else 1

if __name__=='__main__':
    sys.exit(main())

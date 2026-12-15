"""QSA-16 independent mathematical oracle for synthetic qualification fixtures.

Reference-only Python, not a production or constant-time implementation.
The 32-byte key profile follows RFC 8439. The 16-byte key profile models
QSC's documented legacy extension and is not an RFC 8439 profile.
No QSC code is imported or executed by this module.
"""
import argparse
import hashlib
import json
import struct

MASK = (1 << 32) - 1
P = (1 << 130) - 5


def rotl(x, n):
    return ((x << n) | (x >> (32 - n))) & MASK


def quarter(a, b, c, d):
    a = (a + b) & MASK
    d = rotl(d ^ a, 16)
    c = (c + d) & MASK
    b = rotl(b ^ c, 12)
    a = (a + b) & MASK
    d = rotl(d ^ a, 8)
    c = (c + d) & MASK
    b = rotl(b ^ c, 7)
    return a, b, c, d


def block(key, nonce, counter):
    if len(nonce) != 12 or len(key) not in (16, 32) or not 0 <= counter <= MASK:
        raise ValueError('Invalid ChaCha reference parameters')
    constants = b'expand 32-byte k' if len(key) == 32 else b'expand 16-byte k'
    key_words = key if len(key) == 32 else key * 2
    initial = list(struct.unpack('<16I', constants + key_words + struct.pack('<I', counter) + nonce))
    x = initial.copy()
    for _ in range(10):
        for a, b, c, d in ((0, 4, 8, 12), (1, 5, 9, 13), (2, 6, 10, 14), (3, 7, 11, 15),
                           (0, 5, 10, 15), (1, 6, 11, 12), (2, 7, 8, 13), (3, 4, 9, 14)):
            x[a], x[b], x[c], x[d] = quarter(x[a], x[b], x[c], x[d])
    return struct.pack('<16I', *((a + b) & MASK for a, b in zip(x, initial)))


def stream(key, nonce, counter, message):
    blocks = (len(message) + 63) // 64
    if not 0 <= counter <= MASK or blocks > (1 << 32) - counter:
        raise ValueError('Counter capacity exceeded')
    return b''.join(bytes(a ^ b for a, b in zip(message[i * 64:(i + 1) * 64], block(key, nonce, counter + i)))
                    for i in range(blocks))


def poly1305(key, message):
    if len(key) != 32:
        raise ValueError('Poly1305 key must contain 32 bytes')
    r = int.from_bytes(key[:16], 'little') & 0x0ffffffc0ffffffc0ffffffc0fffffff
    s = int.from_bytes(key[16:], 'little')
    h = 0
    for i in range(0, len(message), 16):
        n = int.from_bytes(message[i:i + 16] + b'\x01', 'little')
        h = ((h + n) * r) % P
    return ((h + s) % (1 << 128)).to_bytes(16, 'little')


def pad16(message):
    return message + bytes((-len(message)) % 16)


def aead(key, nonce, aad, message):
    ciphertext = stream(key, nonce, 1, message)
    auth = pad16(aad) + pad16(ciphertext) + struct.pack('<QQ', len(aad), len(ciphertext))
    return ciphertext + poly1305(block(key, nonce, 0)[:32], auth)


def self_check():
    """Check fixed RFC answers before allowing oracle use in a CI campaign."""
    checks = [
        ('RFC8439-2.1.1', quarter(0x11111111, 0x01020304, 0x9b8d6f43, 0x01234567),
         (0xea2a92f4, 0xcb1cf8ce, 0x4581472e, 0x5881c4bb)),
        ('RFC8439-2.3.2', block(bytes(range(32)), bytes.fromhex('000000090000004a00000000'), 1).hex(),
         '10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4e'
         'd2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e'),
        ('RFC8439-2.5.2', poly1305(bytes.fromhex('85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b'),
                                 b'Cryptographic Forum Research Group').hex(), 'a8061dc1305136c6c22b8baf0c0127a9'),
        ('RFC8439-2.8.2', aead(bytes(range(0x80, 0xa0)), bytes.fromhex('070000004041424344454647'),
                            bytes.fromhex('50515253c0c1c2c3c4c5c6c7'),
                            b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.").hex(),
         'd31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6'
         '3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36'
         '92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc'
         '3ff4def08e4b7a9de576d26586cec64b61161ae10b594f09e26a7e902ecbd0600691'),
    ]
    for name, actual, expected in checks:
        if actual != expected:
            raise RuntimeError(f'{name}: oracle answer differs from fixed RFC answer')
        print(f'PASS {name}')


def fixture_bytes(label, count):
    return hashlib.shake_256(('QSA-16/fixture/v1/' + label).encode('ascii')).digest(count)


def fixtures():
    # Public deterministic messages; no external targets or production key material.
    stream_lengths = (0, 1, 15, 16, 17, 63, 64, 65, 255, 256, 257, 511, 512, 513, 1023, 1024, 1025, 2049, 8191, 8192, 8193)
    mac_lengths = (0, 1, 15, 16, 17, 63, 64, 65, 127, 128, 129, 1023, 1024, 1025, 8191, 8192, 8193, 8320)
    records = []
    for keylen in (16, 32):
        for length in stream_lengths:
            ident = f'STREAM-{keylen * 8}-{length}'
            key = fixture_bytes(ident + '/key', keylen)
            nonce = fixture_bytes(ident + '/nonce', 12)
            message = fixture_bytes(ident + '/msg', length)
            records.append(dict(id=ident, subject='chacha', key=key.hex(), nonce=nonce.hex(), counter=0,
                                message=message.hex(), expected=stream(key, nonce, 0, message).hex()))
        for length in stream_lengths:
            for aadlen in (0, 1, 15, 16, 17, 33):
                ident = f'AEAD-{keylen * 8}-{length}-{aadlen}'
                key = fixture_bytes(ident + '/key', keylen)
                nonce = fixture_bytes(ident + '/nonce', 12)
                message = fixture_bytes(ident + '/msg', length)
                aad = fixture_bytes(ident + '/aad', aadlen)
                records.append(dict(id=ident, subject='aead', key=key.hex(), nonce=nonce.hex(), aad=aad.hex(),
                                    message=message.hex(), expected=aead(key, nonce, aad, message).hex()))
    for length in mac_lengths:
        ident = f'POLY1305-{length}'
        key = fixture_bytes(ident + '/key', 32)
        message = fixture_bytes(ident + '/msg', length)
        records.append(dict(id=ident, subject='poly1305', key=key.hex(), message=message.hex(),
                            expected=poly1305(key, message).hex()))
    return dict(schema='qsa16-reference-fixtures-v1', fixture_domain='QSA-16/fixture/v1/', records=records)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--emit', help='Write public fixture JSON after RFC oracle checks')
    args = parser.parse_args()
    self_check()
    if args.emit:
        with open(args.emit, 'w', encoding='utf-8') as out:
            json.dump(fixtures(), out, indent=2)
            out.write('\n')


if __name__ == '__main__':
    main()

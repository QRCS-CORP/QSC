"""Encode deterministic public fixtures for the native qualification harness."""
import json
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'References'))
import reference


def encode(path, records):
    with path.open('wb') as f:
        f.write(struct.pack('<I', len(records)))
        for r in records:
            key = bytes.fromhex(r['key'])
            nonce = bytes.fromhex(r.get('nonce', '00' * 12))
            aad = bytes.fromhex(r.get('aad', ''))
            msg = bytes.fromhex(r['message'])
            exp = bytes.fromhex(r['expected'])
            f.write(struct.pack('<5I', len(key), len(aad), len(msg), len(exp), r.get('counter', 0)))
            f.write(key + nonce + aad + msg + exp)


def generate(out):
    reference.self_check()
    records = reference.fixtures()['records']
    fixed = [
        dict(id='RFC8439-2.3.2', key=bytes(range(32)).hex(), nonce='000000090000004a00000000', counter=1,
             message='00' * 64, expected='10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4ed2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e'),
        dict(id='RFC8439-2.5.2', key='85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b', message=b'Cryptographic Forum Research Group'.hex(), expected='a8061dc1305136c6c22b8baf0c0127a9'),
        dict(id='RFC8439-2.8.2', key=bytes(range(0x80, 0xa0)).hex(), nonce='070000004041424344454647', aad='50515253c0c1c2c3c4c5c6c7', message=b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.".hex(), expected='d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b3692ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc3ff4def08e4b7a9de576d26586cec64b61161ae10b594f09e26a7e902ecbd0600691')]
    groups = {'stream-kat': [fixed[0]], 'stream': [r for r in records if r['subject']=='chacha'],
              'poly-kat': [fixed[1]], 'poly': [r for r in records if r['subject']=='poly1305'],
              'aead-kat': [fixed[2]], 'aead-standard': [r for r in records if r['subject']=='aead' and len(r['key'])==64],
              'aead-legacy': [r for r in records if r['subject']=='aead' and len(r['key'])==32]}
    if [len(v) for v in groups.values()] != [1,42,1,18,1,126,126]:
        raise RuntimeError('Unexpected fixture counts')
    for name, rows in groups.items():
        encode(out / (name + '.bin'), rows)
    (out/'fixtures.json').write_text(json.dumps(groups, indent=2)+'\n')
    return [str(out/(name+'.bin')) for name in groups]

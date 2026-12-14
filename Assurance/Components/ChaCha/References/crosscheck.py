"""Hosted independent oracle reconciliation using the installed cryptography/OpenSSL library."""
import hashlib
import json
import os
import struct
import sys
from pathlib import Path
import cryptography
from cryptography.hazmat.backends.openssl.backend import backend
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.poly1305 import Poly1305
import reference


def main():
    if os.getenv('GITHUB_ACTIONS')!='true':
        raise RuntimeError('Hosted execution required')
    out=Path(sys.argv[1]); out.mkdir(parents=True,exist_ok=False)
    rec=dict(campaign='QSA-16',source_commit='8d2ed568276a8009cf4bea8181640ee149c71a46',assurance_commit=os.getenv('GITHUB_SHA'),cryptography=cryptography.__version__,openssl=backend.openssl_version_text(),status='incomplete',cases=[])
    try:
        reference.self_check()
        records=reference.fixtures()['records']
        for r in records:
            key=bytes.fromhex(r['key']); msg=bytes.fromhex(r['message']); expected=bytes.fromhex(r['expected'])
            if len(key)!=32: continue
            if r['subject']=='poly1305':
                actual=Poly1305.generate_tag(key,msg)
            elif r['subject']=='aead':
                actual=ChaCha20Poly1305(key).encrypt(bytes.fromhex(r['nonce']),msg,bytes.fromhex(r['aad']))
            else:
                # Same initial words for small records, with no crossing of the 32-bit counter boundary.
                nonce=struct.pack('<I',r['counter'])+bytes.fromhex(r['nonce'])
                enc=Cipher(algorithms.ChaCha20(key,nonce),mode=None).encryptor()
                actual=enc.update(msg)+enc.finalize()
            good=actual==expected
            rec['cases'].append(dict(id=r['id'],status='pass' if good else 'fail'))
            if not good: raise RuntimeError('Reference discrepancy: '+r['id'])
        if len(rec['cases'])!=165: raise RuntimeError('Unexpected reference comparison count')
        rec['status']='executed_review_pending'
    except Exception as exc:
        rec['error']=str(exc)
    finally:
        (out/'results.json').write_text(json.dumps(rec,indent=2)+'\n')
        (out/'SHA256SUMS').write_text(hashlib.sha256((out/'results.json').read_bytes()).hexdigest()+'  results.json\n')
        print(json.dumps({k:v for k,v in rec.items() if k!='cases'},indent=2))
    return 0 if rec['status']=='executed_review_pending' else 1

if __name__=='__main__':
    sys.exit(main())

"""Public deterministic fixtures, repository NIST AESAVS files, and OpenSSL-backed differential vectors."""
import re
import struct
from pathlib import Path
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import cryptography
from cryptography.hazmat.backends.openssl.backend import backend

ROOT = Path(__file__).resolve().parents[4]
def fixture(n, tag):
    return bytes((i*29+n*17+(i>>3)+tag*43)&255 for i in range(n))

def enc(key, mode, data):
    op = Cipher(algorithms.AES(key), mode).encryptor()
    return op.update(data)+op.finalize()

def record(f,key,iv,aad,msg,expected):
    assert len(key) in (16,32) and len(iv)<=32 and len(aad)<=256 and len(msg)<=256 and len(expected)<=288
    f.write(struct.pack("<4H",len(msg),len(iv),len(aad),len(expected)))
    f.write(key+iv+aad+msg+expected)

def nist_rows(bits,mode):
    folder=ROOT/"Source/QSCTest/AESAVS"/mode
    for kind,names in (("KAT",("VarKey","VarTxt")),("MMT",("MMT",))):
        for name in names:
            path=folder/kind/f"{mode}{name}{bits}.rsp"
            data=path.read_text()
            rows=re.split(r"(?m)^COUNT\s*=\s*\d+\s*$",data)
            for row in rows[1:]:
                fields=dict(re.findall(r"(?m)^(KEY|IV|PLAINTEXT|CIPHERTEXT)\s*=\s*([a-fA-F0-9]+)\s*$",row))
                if all(k in fields for k in ("KEY","PLAINTEXT","CIPHERTEXT")):
                    yield tuple(bytes.fromhex(fields.get(k,"")) for k in ("KEY","IV","PLAINTEXT","CIPHERTEXT"))

def main():
    print("cryptography",cryptography.__version__,"OpenSSL",backend.openssl_version_text(),flush=True)
    assert enc(bytes.fromhex("000102030405060708090a0b0c0d0e0f"),modes.ECB(),bytes.fromhex("00112233445566778899aabbccddeeff")).hex()=="69c4e0d86a7b0430d8cdb78070b4c55a"
    assert AESGCM(bytes(16)).encrypt(bytes(12),bytes(16),b"").hex()=="0388dace60b6a392f328c2b971b2fe78ab6e47d42cec13bdf53a67b21257bddf"
    for bits in (128,256):
        for mode in ("ecb","cbcblock","cbc","ctrbe","ctrle","gcm"):
            count=0
            with Path(f"{mode}{bits}.bin").open("wb") as f:
                if mode in ("ecb","cbcblock"):
                    for key,iv,msg,expected in nist_rows(bits,"ECB" if mode=="ecb" else "CBC"):
                        if mode=="ecb":
                            iv=bytes(16)
                        record(f,key,iv,b"",msg,expected)
                        count+=1
                    assert count>0
                lengths=(16,32,48,64,80,128,256) if mode in ("ecb","cbcblock") else (0,1,15,16,17,31,32,33,63,64,65,127,128,129,255,256)
                for n in lengths:
                    if mode.startswith("ctr") and n==0:
                        continue
                    for tag in range(3):
                        key=fixture(bits//8,tag+1)
                        msg=fixture(n,tag+4)
                        iv=fixture(16,tag+7)
                        aad=b""
                        if mode=="ecb":
                            expected=enc(key,modes.ECB(),msg)
                        elif mode=="cbcblock":
                            expected=enc(key,modes.CBC(iv),msg)
                        elif mode=="cbc":
                            pad=16-n%16
                            expected=enc(key,modes.CBC(iv),msg+bytes([pad])*pad)
                        elif mode=="ctrbe":
                            expected=enc(key,modes.CTR(iv),msg)
                        elif mode=="ctrle":
                            ctr=int.from_bytes(iv,"little")
                            stream=enc(key,modes.ECB(),b"".join(((ctr+i)%(1<<128)).to_bytes(16,"little") for i in range((n+15)//16)))
                            expected=bytes(a^b for a,b in zip(msg,stream))
                        else:
                            iv=fixture((8,12,32)[tag],tag+7)
                            aad=fixture((0,17,256)[tag],tag+10)
                            expected=AESGCM(key).encrypt(iv,msg,aad)
                        record(f,key,iv,aad,msg,expected)
                        count+=1
            print(mode,bits,count,flush=True)
    with Path("hba256.bin").open("wb") as f:
        for key,iv,aad,msg,expected in [["000102030405060708090A0B0C0D0E0F000102030405060708090A0B0C0D0E0F","FFFEFDFCFBFAF9F8F7F6F5F4F3F2F1F0","FACEDEADBEEFABADDAD2FEEDFACEDEADBEEFFEED","00000000000000000000000000000001","B9121B5448F0C737C9D1CB5DDF465CB3904D9ADC483352C11AEB4BF6C79EE81D0BF06A96DFA43A6278484BA791F90D55"],["000102030405060708090A0B0C0D0E0F000102030405060708090A0B0C0D0E0F","10000000000000000000000000000000","FEEDFACEDEADBEEFFEEDFACEDEADBEEFABADDAD2","1000000000000000000000000000000000000000000000000000000000000000","C266FF3A9FD867F245C06B2A326784A076D26965F56B26BDBF084A17CD29D99A0D77B1A30DF708C1E4D421666279EA779FA7F05A78F52F8F488197B74563BA85"],["000102030405060708090A0B0C0D0E0F000102030405060708090A0B0C0D0E0F","00000000000000000000000000000001","ADBEEFABADDAD2FEEDFACEDEADBEEFFEEDFACEDE","D9313225F88406E5A55909C5AFF5269A86A7A9531534F7DA2E4C303D8A318A721C3C0C95956809532FCF0E2449A6B525B16AEDF5AA0DE657BA637B391AAFD255","85B9D4BC71D2DA86E1B46547C5DAC28A811510357F3AE7F0A89AC35CFDB9FD91B1FD0FEA03ACAD19E449EDA57CCFB5D7C5DADF1902868F49A978A769A19397923D2F5AF93DCE9C070695D298D94D5AE015579AF8FED2FBB7100F97DA2F10E45D"]]:
            record(f,*map(bytes.fromhex,(key,iv,aad,msg,expected)))
    print("HBA: three retained CEX known-answer vectors",flush=True)

if __name__=="__main__":
    main()

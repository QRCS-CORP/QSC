# Stage 6: SLH-DSA X.509 interoperability vectors

These certificate fixtures give the reader an independent source for the encoded inputs. The [X.509 qualification report](../../../../../Assurance-Reports/Components/X509.md) identifies the actual certificate decisions and tested policy. A fixture in this directory carries no execution verdict by itself.

These are independent OpenSSL 3.5.9-generated test vectors for the six pure SHAKE SLH-DSA parameter sets. They are not production credentials. **All included private keys are public test data and must never be used for deployment.**

Each profile directory contains:

| File | Purpose |
|---|---|
| `ca.cert.der` | Self-signed CA certificate, with certificate-signing and CRL-signing usage |
| `ca.key.der` | Unencrypted PKCS #8 CA key, also used as a deliberately unrelated key for leaf matching |
| `leaf.cert.der` | CA-issued non-CA signer certificate with digital-signature usage |
| `leaf.key.der` | Unencrypted PKCS #8 leaf key |
| `leaf.csr.pem` | Independently signed PKCS #10 request |

The Stage 6 test loads these files from the normal QSCTest working directory, the same location used by the other X.509 stages. It verifies the independent certificate path at the leaf's notBefore time (within the fixture validity period), not the current system time, so fixture expiry does not cause a false failure. New objects are generated and verified in memory; no output files are created by the suite.

The test expects QSC rebuilt with the SLH-DSA X.509 extension. The interactive runner includes section 05.10, and `tls_x509_qualification.c` reports `QUAL_X509_6`.

## Regenerating independent vectors

Run the following commands inside an isolated temporary directory, once for each of

- SLH-DSA-SHAKE-128s
- SLH-DSA-SHAKE-128f
- SLH-DSA-SHAKE-192s
- SLH-DSA-SHAKE-192f
- SLH-DSA-SHAKE-256s
- SLH-DSA-SHAKE-256f

Use an OpenSSL version supporting the six algorithms, such as 3.5.9. These commands produce equivalent fresh test keys and certificates; their bytes are random, not deterministic known-answer values.

```sh
alg=SLH-DSA-SHAKE-256f
openssl genpkey -algorithm "$alg" -out ca.key
openssl req -new -x509 -key ca.key -subj /CN=TestCA -days 30 \
  -addext basicConstraints=critical,CA:TRUE \
  -addext keyUsage=critical,keyCertSign,cRLSign -out ca.pem
openssl genpkey -algorithm "$alg" -out leaf.key
openssl req -new -key leaf.key -subj /CN=TestSigner -out leaf.csr.pem
printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n' > leaf.ext
openssl x509 -req -in leaf.csr.pem -CA ca.pem -CAkey ca.key -CAcreateserial \
  -days 20 -extfile leaf.ext -out leaf.pem
openssl x509 -in ca.pem -outform DER -out ca.cert.der
openssl x509 -in leaf.pem -outform DER -out leaf.cert.der
openssl pkcs8 -topk8 -nocrypt -in ca.key -outform DER -out ca.key.der
openssl pkcs8 -topk8 -nocrypt -in leaf.key -outform DER -out leaf.key.der
openssl verify -CAfile ca.pem leaf.pem
openssl req -in leaf.csr.pem -verify -noout
```

Copy only the five specified test fixture files to the matching Stage6 profile directory.

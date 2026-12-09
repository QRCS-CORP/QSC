/* 2020-2026 Quantum Resistant Cryptographic Solutions Corporation
 * All Rights Reserved.
 *
 * NOTICE:
 * This software and all accompanying materials are the exclusive property of
 * Quantum Resistant Cryptographic Solutions Corporation (QRCS). The intellectual
 * and technical concepts contained herein are proprietary to QRCS and are
 * protected under applicable Canadian, U.S., and international copyright,
 * patent, and trade secret laws.
 *
 * CRYPTOGRAPHIC ALGORITHMS AND IMPLEMENTATIONS:
 * - This software includes implementations of cryptographic primitives and
 *   algorithms that are standardized or in the public domain, such as AES
 *   and SHA-3, which are not proprietary to QRCS.
 * - This software also includes cryptographic primitives, constructions, and
 *   algorithms designed by QRCS, including but not limited to RCS, SCB, CSX, QMAC, and
 *   related components, which are proprietary to QRCS.
 * - All source code, implementations, protocol compositions, optimizations,
 *   parameter selections, and engineering work contained in this software are
 *   original works of QRCS and are protected under this license.
 *
 * LICENSE AND USE RESTRICTIONS:
 * - This software is licensed under the Quantum Resistant Cryptographic Solutions
 *   Public Research and Evaluation License (QRCS-PREL), 2025-2026.
 * - Permission is granted solely for non-commercial evaluation, academic research,
 *   cryptographic analysis, interoperability testing, and feasibility assessment.
 * - Commercial use, production deployment, commercial redistribution, or
 *   integration into products or services is strictly prohibited without a
 *   separate written license agreement executed with QRCS.
 * - Licensing and authorized distribution are solely at the discretion of QRCS.
 *
 * EXPERIMENTAL CRYPTOGRAPHY NOTICE:
 * Portions of this software may include experimental, novel, or evolving
 * cryptographic designs. Use of this software is entirely at the user's risk.
 *
 * DISCLAIMER:
 * THIS SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO WARRANTIES OF MERCHANTABILITY, FITNESS
 * FOR A PARTICULAR PURPOSE, SECURITY, OR NON-INFRINGEMENT. QRCS DISCLAIMS ALL
 * LIABILITY FOR ANY DIRECT, INDIRECT, INCIDENTAL, OR CONSEQUENTIAL DAMAGES
 * ARISING FROM THE USE OR MISUSE OF THIS SOFTWARE.
 *
 * FULL LICENSE:
 * This software is subject to the Quantum Resistant Cryptographic Solutions
 * Public Research and Evaluation License (QRCS-PREL), 2025-2026. The complete license terms
 * are provided in the accompanying LICENSE file or at https://www.qrcscorp.ca.
 *
 * Written by: John G. Underhill
 * Contact: contact@qrcscorp.ca
 */

package ca.qrcs.qsc.hardware;

import android.os.Build;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyInfo;
import android.security.keystore.KeyProperties;
import java.math.BigInteger;
import java.security.KeyFactory;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.cert.Certificate;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECFieldFp;
import java.security.spec.ECGenParameterSpec;
import java.util.Arrays;
import javax.security.auth.x500.X500Principal;

/**
 * Android Keystore adapter invoked by QSC JNI on app-owned threads.
 * This class never exports private key material or silently downgrades StrongBox.
 * DIGEST_NONE / NONEwithECDSA is explicitly required for prehashed SHA-256 use;
 * devices that cannot perform it in secure hardware are unsupported for this bridge.
 * Attestation certificates are evidence only, not a verified trust chain.
 */
public final class QscHardwareKeystore
{
    /** AndroidKeyStore instance for the calling app's security namespace. */
    private final KeyStore store;

    /** Persistent alias created by this instance, never another application's key. */
    private String createdAlias;

    /** Optional fresh challenge used only for the next newly generated key. */
    private byte[] nextAttestationChallenge;

    /** Construct an app-owned Keystore bridge. @throws Exception on provider failure. */
    public QscHardwareKeystore() throws Exception
    {
        store = KeyStore.getInstance("AndroidKeyStore");
        store.load(null);
        createdAlias = null;
    }

    /**
     * Return 1 for hardware TEE, 2 for hardware StrongBox, 0 for software,
     * -1 for missing key. Throws on malformed/unsupported metadata.
     * @param alias exact app-scoped key name
     * @return security tier, not remote attestation
     * @throws Exception on authorization or provider failure
     */
    public int securityLevel(String alias) throws Exception
    {
        PrivateKey privateKey;
        KeyFactory factory;
        KeyInfo information;

        privateKey = (PrivateKey)store.getKey(alias, null);

        if (privateKey == null)
        {
            return -1;
        }

        if (privateKey.getEncoded() != null)
        {
            throw new SecurityException("QSC refuses an exportable private key");
        }

        factory = KeyFactory.getInstance(privateKey.getAlgorithm(), "AndroidKeyStore");
        information = factory.getKeySpec(privateKey, KeyInfo.class);

        if (Build.VERSION.SDK_INT >= 31)
        {
            if (information.getSecurityLevel() == KeyProperties.SECURITY_LEVEL_STRONGBOX)
            {
                return 2;
            }

            if (information.getSecurityLevel() == KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT)
            {
                return 1;
            }
        }
        else if (information.isInsideSecureHardware())
        {
            // Pre-API31 information does not distinguish TEE from StrongBox.
            return 1;
        }

        return 0;
    }

    /**
     * Query whether this key requires Android user authentication for signing.
     * @param alias exact persistent Keystore identity
     * @return true if the live key policy requires user authentication
     * @throws Exception on key absence or unsupported metadata
     */
    public boolean userAuthRequired(String alias) throws Exception
    {
        PrivateKey privateKey;
        KeyFactory factory;
        KeyInfo information;

        privateKey = (PrivateKey)store.getKey(alias, null);

        if (privateKey == null)
        {
            throw new SecurityException("Missing Android Keystore key");
        }

        factory = KeyFactory.getInstance(privateKey.getAlgorithm(), "AndroidKeyStore");
        information = factory.getKeySpec(privateKey, KeyInfo.class);
        return information.isUserAuthenticationRequired();
    }

    /**
     * Return uncompressed SEC1 P-256 point from app Keystore certificate.
     * @param alias exact persistent app-scoped alias
     * @return 65-byte public point or null if absent
     * @throws Exception on invalid point or unavailable provider
     */
    public byte[] publicPoint(String alias) throws Exception
    {
        Certificate certificate;
        ECPublicKey publicKey;
        byte[] point;

        certificate = store.getCertificate(alias);

        if (certificate == null)
        {
            return null;
        }

        if (!(certificate.getPublicKey() instanceof ECPublicKey))
        {
            throw new SecurityException("QSC requires a P-256 EC public key");
        }

        publicKey = (ECPublicKey)certificate.getPublicKey();

        if (!(publicKey.getParams().getCurve().getField() instanceof ECFieldFp) ||
            publicKey.getParams().getCurve().getField().getFieldSize() != 256)
        {
            throw new SecurityException("QSC only supports P-256 keys");
        }

        point = new byte[65];
        point[0] = 4;
        fillCoordinate(publicKey.getW().getAffineX(), point, 1);
        fillCoordinate(publicKey.getW().getAffineY(), point, 33);
        return point;
    }

    /**
     * Copy 256-bit nonnegative big-endian EC coordinate into caller array.
     * @param value nonnegative EC coordinate
     * @param point destination SEC1 public point
     * @param offset first coordinate byte
     */
    private static void fillCoordinate(BigInteger value, byte[] point, int offset)
    {
        byte[] encoded;
        int start;
        int count;

        encoded = value.toByteArray();
        start = encoded.length > 32 && encoded[0] == 0 ? 1 : 0;
        count = encoded.length - start;

        if (value.signum() < 0 || count > 32)
        {
            throw new SecurityException("Invalid P-256 coordinate");
        }

        System.arraycopy(encoded, start, point, offset + 32 - count, count);
    }

    /**
     * Configure a one-use fresh attestation challenge for the next key generation.
     * The caller must validate the resulting chain against pinned trust roots and
     * challenge freshness externally; this method does not verify attestation.
     * @param challenge caller nonce, between 16 and 128 bytes
     */
    public void setAttestationChallenge(byte[] challenge)
    {
        if (challenge == null || challenge.length < 16 || challenge.length > 128)
        {
            throw new IllegalArgumentException("Attestation challenge length must be 16..128 bytes");
        }

        if (nextAttestationChallenge != null)
        {
            Arrays.fill(nextAttestationChallenge, (byte)0);
        }

        nextAttestationChallenge = challenge.clone();
    }

    /**
     * Generate a new non-exportable P-256 key with DIGEST_NONE authorization.
     * @param alias unique persistent alias, never overwritten
     * @param requireStrongBox reject hardware that cannot provide StrongBox
     * @return true if key was generated by selected Android Keystore service
     * @throws Exception on unavailable hardware, unsupported digest, or authentication error
     */
    public boolean createP256(String alias, boolean requireStrongBox) throws Exception
    {
        KeyPairGenerator generator;
        KeyGenParameterSpec.Builder builder;

        if (store.containsAlias(alias))
        {
            return false;
        }

        generator = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore");
        builder = new KeyGenParameterSpec.Builder(alias,
            KeyProperties.PURPOSE_SIGN | KeyProperties.PURPOSE_VERIFY)
            .setAlgorithmParameterSpec(new ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_NONE)
            .setCertificateSubject(new X500Principal("CN=QSC Device Identity"));

        if (requireStrongBox)
        {
            if (Build.VERSION.SDK_INT < 28)
            {
                throw new UnsupportedOperationException("StrongBox requires Android API 28");
            }

            builder.setIsStrongBoxBacked(true);
        }

        if (nextAttestationChallenge != null)
        {
            builder.setAttestationChallenge(nextAttestationChallenge);
        }

        try
        {
            generator.initialize(builder.build());
            generator.generateKeyPair();
            createdAlias = alias;
            return true;
        }
        finally
        {
            if (nextAttestationChallenge != null)
            {
                Arrays.fill(nextAttestationChallenge, (byte)0);
                nextAttestationChallenge = null;
            }
        }
    }

    /**
     * Remove only a key created by this bridge after a failed initialization.
     * @param alias alias matching this instance's newly created key
     * @return true if deletion completed; otherwise false
     * @throws Exception on Keystore failure
     */
    public boolean rollbackCreated(String alias) throws Exception
    {
        if (createdAlias == null || !createdAlias.equals(alias))
        {
            return false;
        }

        store.deleteEntry(alias);
        createdAlias = null;
        return true;
    }

    /**
     * Sign exactly one precomputed SHA-256 digest with hardware ECDSA without rehash.
     * @param alias persistent app-owned key alias
     * @param digest exactly 32 SHA-256 bytes
     * @return DER-encoded ECDSA signature; JNI converts DER to fixed raw r||s
     * @throws Exception if NONEwithECDSA is not supported by this hardware key
     */
    public byte[] signSha256Digest(String alias, byte[] digest) throws Exception
    {
        PrivateKey privateKey;
        Signature signer;

        if (digest == null || digest.length != 32)
        {
            throw new IllegalArgumentException("QSC requires a SHA-256 digest");
        }

        privateKey = (PrivateKey)store.getKey(alias, null);

        if (privateKey == null || privateKey.getEncoded() != null)
        {
            throw new SecurityException("QSC protected key missing or exportable");
        }

        signer = Signature.getInstance("NONEwithECDSA", "AndroidKeyStore");
        signer.initSign(privateKey);
        signer.update(digest);
        return signer.sign();
    }

    /**
     * Return DER certificate chain for externally verified fresh attestation.
     * This method does not verify issuer, challenge, certificate dates or revocation.
     * @param alias existing AndroidKeystore key alias
     * @return ASN.1 DER-encoded certificate array or empty array if missing
     * @throws Exception on Keystore/certificate encoding errors
     */
    public byte[][] attestationChain(String alias) throws Exception
    {
        Certificate[] chain;
        byte[][] result;
        int i;

        chain = store.getCertificateChain(alias);

        if (chain == null)
        {
            return new byte[0][];
        }

        result = new byte[chain.length][];

        for (i = 0; i < chain.length; ++i)
        {
            result[i] = chain[i].getEncoded();
        }

        return result;
    }
}

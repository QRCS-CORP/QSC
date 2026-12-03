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

#include "x509keywrite.h"
#include "encoding.h"
#include "kyber.h"
#include "memutils.h"
#include "sha3.h"
#include "stringutils.h"
#include "x509spki.h"
#include "x509write.h"

/* \cond DOXYGEN_NO_DOCUMENT */

#define QSC_X509_PEM_PKCS8_LABEL "PRIVATE KEY"
#define QSC_X509_PEM_SEC1_LABEL "EC PRIVATE KEY"
#define QSC_X509_EC_PUBLIC_KEY_ENCODE_MAX 133U

static size_t x509_keywrite_ml_dsa_private_size(qsc_x509_pqc_parameter_set parameter)
{
    size_t klen;

    switch (parameter)
    {
        case QSC_X509_PQC_PARAMETER_SET_ML_DSA_44:
            klen = QSC_X509_ML_DSA_44_PRIVATEKEY_SIZE;
            break;
        case QSC_X509_PQC_PARAMETER_SET_ML_DSA_65:
            klen = QSC_X509_ML_DSA_65_PRIVATEKEY_SIZE;
            break;
        case QSC_X509_PQC_PARAMETER_SET_ML_DSA_87:
            klen = QSC_X509_ML_DSA_87_PRIVATEKEY_SIZE;
            break;
        default:
            klen = 0U;
    }

    return klen;
}

static size_t x509_keywrite_ml_dsa_public_size(qsc_x509_pqc_parameter_set parameter)
{
    size_t klen;

    switch (parameter)
    {
        case QSC_X509_PQC_PARAMETER_SET_ML_DSA_44:
            klen = QSC_X509_ML_DSA_44_PUBLICKEY_SIZE;
            break;
        case QSC_X509_PQC_PARAMETER_SET_ML_DSA_65:
            klen = QSC_X509_ML_DSA_65_PUBLICKEY_SIZE;
            break;
        case QSC_X509_PQC_PARAMETER_SET_ML_DSA_87:
            klen = QSC_X509_ML_DSA_87_PUBLICKEY_SIZE;
            break;
        default:
            klen = 0U;
    }

    return klen;
}

static size_t x509_keywrite_ml_kem_private_size(qsc_x509_pqc_parameter_set parameter)
{
    size_t klen;

    switch (parameter)
    {
        case QSC_X509_PQC_PARAMETER_SET_ML_KEM_512:
            klen = QSC_X509_ML_KEM_512_PRIVATEKEY_SIZE;
            break;
        case QSC_X509_PQC_PARAMETER_SET_ML_KEM_768:
            klen = QSC_X509_ML_KEM_768_PRIVATEKEY_SIZE;
            break;
        case QSC_X509_PQC_PARAMETER_SET_ML_KEM_1024:
            klen = QSC_X509_ML_KEM_1024_PRIVATEKEY_SIZE;
            break;
        default:
            klen = 0U;
    }

    return klen;
}

static size_t x509_keywrite_ml_kem_public_size(qsc_x509_pqc_parameter_set parameter)
{
    size_t klen;

    switch (parameter)
    {
        case QSC_X509_PQC_PARAMETER_SET_ML_KEM_512:
            klen = QSC_X509_ML_KEM_512_PUBLICKEY_SIZE;
            break;
        case QSC_X509_PQC_PARAMETER_SET_ML_KEM_768:
            klen = QSC_X509_ML_KEM_768_PUBLICKEY_SIZE;
            break;
        case QSC_X509_PQC_PARAMETER_SET_ML_KEM_1024:
            klen = QSC_X509_ML_KEM_1024_PUBLICKEY_SIZE;
            break;
        default:
            klen = 0U;
    }

    return klen;
}

static qsc_asn1_status x509_keywrite_validate_ml_dsa_material(const qsc_x509_algorithm_identifier* algorithm, const uint8_t* privatekey, 
    size_t privatekeylen, const uint8_t* publickey, size_t publickeylen, bool publickeypresent)
{
    const size_t expectedpriv = (algorithm == NULL) ? 0U : x509_keywrite_ml_dsa_private_size(algorithm->pqcparameter);
    const size_t expectedpub = (algorithm == NULL) ? 0U : x509_keywrite_ml_dsa_public_size(algorithm->pqcparameter);
    qsc_asn1_status status;

    if ((algorithm == NULL) || (privatekey == NULL))
    {
        status = QSC_ASN1_STATUS_INVALID_INPUT;
    }
    else if ((expectedpriv == 0U) || (expectedpub == 0U))
    {
        status = QSC_ASN1_STATUS_UNSUPPORTED;
    }
    else if (privatekeylen != expectedpriv)
    {
        status = QSC_ASN1_STATUS_INVALID_LENGTH;
    }
    else if ((publickeypresent == true) && ((publickey == NULL) || (publickeylen != expectedpub)))
    {
        status = QSC_ASN1_STATUS_INVALID_LENGTH;
    }
    else
    {
        status = QSC_ASN1_STATUS_SUCCESS;
    }

    return status;
}

static qsc_asn1_status x509_keywrite_validate_ml_kem_material(const qsc_x509_algorithm_identifier* algorithm, const uint8_t* privatekey, 
    size_t privatekeylen, const uint8_t* publickey, size_t publickeylen, bool publickeypresent)
{
    uint8_t digest[QSC_SHA3_256_HASH_SIZE] = { 0U };
    const uint8_t* embeddedpublic;
    const uint8_t* storedhash;
    const size_t expectedpriv = (algorithm == NULL) ? 0U : x509_keywrite_ml_kem_private_size(algorithm->pqcparameter);
    const size_t expectedpub = (algorithm == NULL) ? 0U : x509_keywrite_ml_kem_public_size(algorithm->pqcparameter);
    size_t privatecomponentlen;
    qsc_asn1_status status;

    embeddedpublic = (const uint8_t*)NULL;
    storedhash = (const uint8_t*)NULL;
    privatecomponentlen = 0U;

    if ((algorithm == NULL) || (privatekey == NULL))
    {
        status = QSC_ASN1_STATUS_INVALID_INPUT;
    }
    else if ((expectedpriv == 0U) || (expectedpub == 0U))
    {
        status = QSC_ASN1_STATUS_UNSUPPORTED;
    }
    else if (privatekeylen != expectedpriv)
    {
        status = QSC_ASN1_STATUS_INVALID_LENGTH;
    }
    else if ((publickeypresent == true) && ((publickey == NULL) || (publickeylen != expectedpub)))
    {
        status = QSC_ASN1_STATUS_INVALID_LENGTH;
    }
    else if (expectedpriv <= (expectedpub + (2U * QSC_KYBER_SEED_SIZE)))
    {
        status = QSC_ASN1_STATUS_INVALID_LENGTH;
    }
    else
    {
        privatecomponentlen = expectedpriv - expectedpub - (2U * QSC_KYBER_SEED_SIZE);
        embeddedpublic = privatekey + privatecomponentlen;
        storedhash = embeddedpublic + expectedpub;
        qsc_sha3_compute256(digest, embeddedpublic, expectedpub);

        if (qsc_memutils_are_equal(digest, storedhash, sizeof(digest)) == false)
        {
            status = QSC_ASN1_STATUS_INVALID_ENCODING;
        }
        else if ((publickeypresent == true) && (qsc_memutils_are_equal(publickey, embeddedpublic, expectedpub) == false))
        {
            status = QSC_ASN1_STATUS_INVALID_ENCODING;
        }
        else
        {
            status = QSC_ASN1_STATUS_SUCCESS;
        }
    }

    qsc_memutils_secure_erase(digest, sizeof(digest));

    return status;
}

static size_t x509_keywrite_curve_scalar_size(qsc_x509_named_curve curve)
{
    size_t res;

    if (curve == QSC_X509_NAMED_CURVE_PRIME256V1)
    {
        res = 32U;
    }
    else if (curve == QSC_X509_NAMED_CURVE_SECP384R1)
    {
        res = 48U;
    }
    else if (curve == QSC_X509_NAMED_CURVE_SECP521R1)
    {
        res = 66U;
    }
    else
    {
        res = 0U;
    }

    return res;
}

static size_t x509_keywrite_curve_public_key_size(qsc_x509_named_curve curve)
{
    size_t res;

    if (curve == QSC_X509_NAMED_CURVE_PRIME256V1)
    {
        res = 64U;
    }
    else if (curve == QSC_X509_NAMED_CURVE_SECP384R1)
    {
        res = 96U;
    }
    else if (curve == QSC_X509_NAMED_CURVE_SECP521R1)
    {
        res = 132U;
    }
    else
    {
        res = 0U;
    }

    return res;
}

static qsc_asn1_status x509_keywrite_build_curve_oid(qsc_x509_named_curve curve, qsc_asn1_oid* oid)
{
    qsc_asn1_status status;

    if (oid == NULL)
    {
        status = QSC_ASN1_STATUS_INVALID_INPUT;
    }
    else
    {
        qsc_memutils_clear((uint8_t*)oid, sizeof(qsc_asn1_oid));

        switch (curve)
        {
        case QSC_X509_NAMED_CURVE_PRIME256V1:
        {
            static const uint32_t arcs[] = { 1U, 2U, 840U, 10045U, 3U, 1U, 7U };
            static const uint8_t data[] = { 0x2AU, 0x86U, 0x48U, 0xCEU, 0x3DU, 0x03U, 0x01U, 0x07U };
            oid->arcscount = sizeof(arcs) / sizeof(arcs[0]);
            oid->length = sizeof(data);
            qsc_memutils_copy((uint8_t*)oid->arcs, (const uint8_t*)arcs, sizeof(arcs));
            qsc_memutils_copy(oid->data, data, sizeof(data));
            status = QSC_ASN1_STATUS_SUCCESS;
            break;
        }
        case QSC_X509_NAMED_CURVE_SECP384R1:
        {
            static const uint32_t arcs[] = { 1U, 3U, 132U, 0U, 34U };
            static const uint8_t data[] = { 0x2BU, 0x81U, 0x04U, 0x00U, 0x22U };
            oid->arcscount = sizeof(arcs) / sizeof(arcs[0]);
            oid->length = sizeof(data);
            qsc_memutils_copy((uint8_t*)oid->arcs, (const uint8_t*)arcs, sizeof(arcs));
            qsc_memutils_copy(oid->data, data, sizeof(data));
            status = QSC_ASN1_STATUS_SUCCESS;
            break;
        }
        case QSC_X509_NAMED_CURVE_SECP521R1:
        {
            static const uint32_t arcs[] = { 1U, 3U, 132U, 0U, 35U };
            static const uint8_t data[] = { 0x2BU, 0x81U, 0x04U, 0x00U, 0x23U };
            oid->arcscount = sizeof(arcs) / sizeof(arcs[0]);
            oid->length = sizeof(data);
            qsc_memutils_copy((uint8_t*)oid->arcs, (const uint8_t*)arcs, sizeof(arcs));
            qsc_memutils_copy(oid->data, data, sizeof(data));
            status = QSC_ASN1_STATUS_SUCCESS;
            break;
        }
        default:
        {
            status = QSC_ASN1_STATUS_UNSUPPORTED;
        }
        }
    }

    return status;
}

static qsc_asn1_status x509_keywrite_build_ec_algorithm(qsc_x509_named_curve curve, qsc_x509_algorithm_identifier* algorithm)
{
    qsc_asn1_oid algoid = { 0 };
    qsc_asn1_oid paramoid = { 0 };
    qsc_asn1_status status;

    if (algorithm == NULL)
    {
        status = QSC_ASN1_STATUS_INVALID_INPUT;
    }
    else
    {
        qsc_memutils_clear((uint8_t*)algorithm, sizeof(qsc_x509_algorithm_identifier));

        algoid.arcscount = 6U;
        algoid.length = 7U;
        algoid.arcs[0U] = 1U;
        algoid.arcs[1U] = 2U;
        algoid.arcs[2U] = 840U;
        algoid.arcs[3U] = 10045U;
        algoid.arcs[4U] = 2U;
        algoid.arcs[5U] = 1U;
        algoid.data[0U] = 0x2AU;
        algoid.data[1U] = 0x86U;
        algoid.data[2U] = 0x48U;
        algoid.data[3U] = 0xCEU;
        algoid.data[4U] = 0x3DU;
        algoid.data[5U] = 0x02U;
        algoid.data[6U] = 0x01U;

        if (x509_keywrite_build_curve_oid(curve, &paramoid) != QSC_ASN1_STATUS_SUCCESS)
        {
            status = QSC_ASN1_STATUS_UNSUPPORTED;
        }
        else
        {
            algorithm->oid = QSC_OID_ID_EC_PUBLIC_KEY;
            algorithm->publickey = QSC_X509_PUBLIC_KEY_ALGORITHM_EC;
            algorithm->curve = curve;
            algorithm->pqcparameter = QSC_X509_PQC_PARAMETER_SET_NONE;
            algorithm->algorithm_oid = algoid;
            algorithm->parameter_oid = paramoid;
            algorithm->parameters_present = true;
            algorithm->parameters_null = false;
            algorithm->parameters_oid = true;
            status = QSC_ASN1_STATUS_SUCCESS;
        }
    }

    return status;
}

static qsc_asn1_status x509_keywrite_encode_pem_label(const char* label, const uint8_t* der, size_t derlen, char* output, size_t* outputlen)
{
    qsc_asn1_status status;

    if (((der == NULL) && (derlen != 0U)) || (label == NULL) || (outputlen == NULL))
    {
        status = QSC_ASN1_STATUS_INVALID_INPUT;
    }
    else if ((output == NULL) || (*outputlen == 0U))
    {
        *outputlen = ((derlen + 2U) / 3U) * 4U + 128U;
        status = QSC_ASN1_STATUS_BUFFER_TOO_SMALL;
    }
    else if (qsc_encoding_pem_encode(label, output, *outputlen, der, derlen) == false)
    {
        *outputlen = ((derlen + 2U) / 3U) * 4U + 128U;
        status = QSC_ASN1_STATUS_BUFFER_TOO_SMALL;
    }
    else
    {
        *outputlen = qsc_stringutils_string_size(output) + 1U;
        status = QSC_ASN1_STATUS_SUCCESS;
    }

    return status;
}

static qsc_asn1_status x509_keywrite_encode_ec_private_key_der(const qsc_x509_algorithm_identifier* algorithm, const uint8_t* privatekey, size_t privatekeylen,
    const uint8_t* publickey, size_t publickeylen, bool includeparameters, bool includepublickey, uint8_t* output, size_t* outputlen)
{
    uint8_t ecpoint[QSC_X509_EC_PUBLIC_KEY_ENCODE_MAX] = { 0U };
    uint8_t* content;
    uint8_t* tmp;
    qsc_asn1_oid curveoid;
    size_t expectedpriv;
    size_t expectedpub;
    size_t len;
    size_t pos;
    uint8_t version[1U] = { 0x01U };
    qsc_asn1_status status;

    content = NULL;
    tmp = NULL;

    if ((algorithm == NULL) || ((privatekey == NULL) && (privatekeylen != 0U)) || (outputlen == NULL))
    {
        return QSC_ASN1_STATUS_INVALID_INPUT;
    }

    if ((algorithm->publickey != QSC_X509_PUBLIC_KEY_ALGORITHM_EC) || (algorithm->curve == QSC_X509_NAMED_CURVE_NONE))
    {
        return QSC_ASN1_STATUS_UNSUPPORTED;
    }

    expectedpriv = x509_keywrite_curve_scalar_size(algorithm->curve);
    expectedpub = x509_keywrite_curve_public_key_size(algorithm->curve);

    if ((expectedpriv == 0U) || (privatekeylen != expectedpriv))
    {
        return QSC_ASN1_STATUS_INVALID_LENGTH;
    }

    if ((includepublickey == true) && ((publickey == NULL) || (publickeylen != expectedpub)))
    {
        return QSC_ASN1_STATUS_INVALID_LENGTH;
    }

    content = (uint8_t*)qsc_memutils_malloc(QSC_X509_KEY_WRITE_MAX);
    tmp = (uint8_t*)qsc_memutils_malloc(QSC_X509_KEY_WRITE_MAX);

    if ((content == NULL) || (tmp == NULL))
    {
        status = QSC_ASN1_STATUS_FAILURE;
        goto cleanup;
    }

    qsc_memutils_clear(content, QSC_X509_KEY_WRITE_MAX);
    qsc_memutils_clear(tmp, QSC_X509_KEY_WRITE_MAX);
    qsc_memutils_clear((uint8_t*)&curveoid, sizeof(qsc_asn1_oid));
    status = x509_keywrite_build_curve_oid(algorithm->curve, &curveoid);

    if (status != QSC_ASN1_STATUS_SUCCESS)
    {
        goto cleanup;
    }

    pos = 0U;
    len = QSC_X509_KEY_WRITE_MAX - pos;
    status = qsc_x509_write_integer(version, sizeof(version), content + pos, &len);

    if (status != QSC_ASN1_STATUS_SUCCESS)
    {
        goto cleanup;
    }

    pos += len;
    len = QSC_X509_KEY_WRITE_MAX - pos;
    status = qsc_x509_write_octet_string(privatekey, privatekeylen, content + pos, &len);

    if (status != QSC_ASN1_STATUS_SUCCESS)
    {
        goto cleanup;
    }

    pos += len;

    if (includeparameters == true)
    {
        len = QSC_X509_KEY_WRITE_MAX;
        status = qsc_x509_write_oid(&curveoid, tmp, &len);

        if (status != QSC_ASN1_STATUS_SUCCESS)
        {
            goto cleanup;
        }

        if ((QSC_X509_KEY_WRITE_MAX - pos) < (len + 8U))
        {
            status = QSC_ASN1_STATUS_BUFFER_TOO_SMALL;
            goto cleanup;
        }

        {
            size_t explen;

            explen = QSC_X509_KEY_WRITE_MAX - pos;
            status = qsc_x509_write_explicit(0U, tmp, len, content + pos, &explen);

            if (status != QSC_ASN1_STATUS_SUCCESS)
            {
                goto cleanup;
            }

            pos += explen;
        }
    }

    if (includepublickey == true)
    {
        ecpoint[0U] = 0x04U;
        qsc_memutils_copy(ecpoint + 1U, publickey, publickeylen);
        len = QSC_X509_KEY_WRITE_MAX;
        status = qsc_x509_write_bit_string(ecpoint, publickeylen + 1U, 0U, tmp, &len);

        if (status != QSC_ASN1_STATUS_SUCCESS)
        {
            goto cleanup;
        }

        {
            size_t explen;

            explen = QSC_X509_KEY_WRITE_MAX - pos;
            status = qsc_x509_write_explicit(1U, tmp, len, content + pos, &explen);

            if (status != QSC_ASN1_STATUS_SUCCESS)
            {
                goto cleanup;
            }

            pos += explen;
        }
    }

    status = qsc_x509_write_sequence(content, pos, output, outputlen);

cleanup:

    if (tmp != NULL)
    {
        qsc_memutils_secure_erase(tmp, QSC_X509_KEY_WRITE_MAX);
        qsc_memutils_alloc_free(tmp);
    }

    if (content != NULL)
    {
        qsc_memutils_secure_erase(content, QSC_X509_KEY_WRITE_MAX);
        qsc_memutils_alloc_free(content);
    }

    return status;
}

qsc_asn1_status qsc_x509_private_key_encode_sec1_der(const qsc_x509_private_key* key, bool includeparameters, bool includepublickey, uint8_t* output, size_t* outputlen)
{
    QSC_ASSERT(key != NULL);
    QSC_ASSERT(outputlen != NULL);

    qsc_asn1_status status;

    if ((key != NULL) && (outputlen != NULL))
    {
        status = x509_keywrite_encode_ec_private_key_der(&key->algorithm,
            key->privatekey, key->privatekeylen,
            key->publickey, key->publickeylen,
            includeparameters,
            (includepublickey == true && key->publickey_present == true),
            output, outputlen);
    }
    else
    {
        status = QSC_ASN1_STATUS_INVALID_INPUT;
    }

    return status;
}

qsc_asn1_status qsc_x509_private_key_encode_sec1_pem(const qsc_x509_private_key* key, bool includeparameters, bool includepublickey, char* output, size_t* outputlen)
{
    QSC_ASSERT(key != NULL);
    QSC_ASSERT(outputlen != NULL);

    uint8_t* der;
    size_t derlen;
    qsc_asn1_status status;

    der = NULL;

    if ((key != NULL) && (outputlen != NULL))
    {
        der = (uint8_t*)qsc_memutils_malloc(QSC_X509_KEY_WRITE_MAX);

        if (der != NULL)
        {
            qsc_memutils_clear(der, QSC_X509_KEY_WRITE_MAX);
            derlen = QSC_X509_KEY_WRITE_MAX;
            status = qsc_x509_private_key_encode_sec1_der(key, includeparameters, includepublickey, der, &derlen);

            if (status == QSC_ASN1_STATUS_SUCCESS)
            {
                status = x509_keywrite_encode_pem_label(QSC_X509_PEM_SEC1_LABEL, der, derlen, output, outputlen);
            }

            qsc_memutils_secure_erase(der, QSC_X509_KEY_WRITE_MAX);
            qsc_memutils_alloc_free(der);
        }
        else
        {
            status = QSC_ASN1_STATUS_FAILURE;
        }
    }
    else
    {
        status = QSC_ASN1_STATUS_INVALID_INPUT;
    }

    return status;
}

qsc_asn1_status qsc_x509_private_key_encode_pkcs8_der(const qsc_x509_private_key* key, bool includepublickey, uint8_t* output, size_t* outputlen)
{
    QSC_ASSERT(key != NULL);
    QSC_ASSERT(outputlen != NULL);

    qsc_asn1_status status;

    if ((key != NULL) && (outputlen != NULL))
    {
        status = qsc_x509_private_key_encode_pkcs8_der_ex(&key->algorithm,
            key->privatekey, key->privatekeylen,
            key->publickey, key->publickeylen,
            (includepublickey == true && key->publickey_present == true),
            output, outputlen);
    }
    else
    {
        status = QSC_ASN1_STATUS_INVALID_INPUT;
    }

    return status;
}

qsc_asn1_status qsc_x509_private_key_encode_pkcs8_pem(const qsc_x509_private_key* key, bool includepublickey, char* output, size_t* outputlen)
{
    QSC_ASSERT(key != NULL);
    QSC_ASSERT(outputlen != NULL);

    uint8_t* der;
    size_t derlen;
    qsc_asn1_status status;

    der = NULL;

    if ((key != NULL) && (outputlen != NULL))
    {
        der = (uint8_t*)qsc_memutils_malloc(QSC_X509_KEY_WRITE_MAX);

        if (der != NULL)
        {
            qsc_memutils_clear(der, QSC_X509_KEY_WRITE_MAX);
            derlen = QSC_X509_KEY_WRITE_MAX;
            status = qsc_x509_private_key_encode_pkcs8_der(key, includepublickey, der, &derlen);

            if (status == QSC_ASN1_STATUS_SUCCESS)
            {
                status = x509_keywrite_encode_pem_label(QSC_X509_PEM_PKCS8_LABEL, der, derlen, output, outputlen);
            }

            qsc_memutils_secure_erase(der, QSC_X509_KEY_WRITE_MAX);
            qsc_memutils_alloc_free(der);
        }
        else
        {
            status = QSC_ASN1_STATUS_FAILURE;
        }
    }
    else
    {
        status = QSC_ASN1_STATUS_INVALID_INPUT;
    }

    return status;
}

qsc_asn1_status qsc_x509_private_key_encode_pkcs8_der_ex(const qsc_x509_algorithm_identifier* algorithm, const uint8_t* privatekey, size_t privatekeylen,
    const uint8_t* publickey, size_t publickeylen, bool publickeypresent, uint8_t* output, size_t* outputlen)
{
    QSC_ASSERT(algorithm != NULL);
    QSC_ASSERT(outputlen != NULL);

    uint8_t algbuf[256U] = { 0U };
    uint8_t version[1U] = { 0x00U };
    uint8_t* content;
    uint8_t* bitstr;
    uint8_t* inner;
    qsc_x509_algorithm_identifier localalg;
    const qsc_x509_algorithm_identifier* encalg;
    size_t alglen;
    size_t innerlen;
    size_t len;
    size_t pos;
    qsc_asn1_status status;

    qsc_memutils_clear((uint8_t*)&localalg, sizeof(qsc_x509_algorithm_identifier));
    content = (uint8_t*)NULL;
    bitstr = (uint8_t*)NULL;
    inner = (uint8_t*)NULL;
    encalg = algorithm;
    alglen = 0U;
    innerlen = 0U;
    len = 0U;
    pos = 0U;
    status = QSC_ASN1_STATUS_FAILURE;

    if ((algorithm == NULL) || ((privatekey == NULL) && (privatekeylen != 0U)) || (outputlen == NULL))
    {
        status = QSC_ASN1_STATUS_INVALID_INPUT;
    }
    else
    {
        inner = (uint8_t*)qsc_memutils_malloc(QSC_X509_KEY_WRITE_MAX);
        content = (uint8_t*)qsc_memutils_malloc(QSC_X509_KEY_WRITE_MAX);

        if ((inner == (uint8_t*)NULL) || (content == (uint8_t*)NULL))
        {
            status = QSC_ASN1_STATUS_FAILURE;
        }
        else
        {
            qsc_memutils_clear(inner, QSC_X509_KEY_WRITE_MAX);
            qsc_memutils_clear(content, QSC_X509_KEY_WRITE_MAX);

            if ((publickeypresent == true) && (algorithm->publickey != QSC_X509_PUBLIC_KEY_ALGORITHM_EC))
            {
                version[0U] = 0x01U;
            }

            if (algorithm->publickey == QSC_X509_PUBLIC_KEY_ALGORITHM_EC)
            {
                localalg = *algorithm;
                encalg = &localalg;

                if ((localalg.parameters_oid == false) || (localalg.parameters_present == false) || (localalg.curve == QSC_X509_NAMED_CURVE_NONE))
                {
                    status = x509_keywrite_build_ec_algorithm(algorithm->curve, &localalg);
                }
                else
                {
                    status = QSC_ASN1_STATUS_SUCCESS;
                }

                if (status == QSC_ASN1_STATUS_SUCCESS)
                {
                    innerlen = QSC_X509_KEY_WRITE_MAX;
                    status = x509_keywrite_encode_ec_private_key_der(encalg,
                        privatekey, privatekeylen,
                        publickey, publickeylen,
                        true,
                        publickeypresent,
                        inner, &innerlen);
                }
            }
            else if ((algorithm->publickey == QSC_X509_PUBLIC_KEY_ALGORITHM_ED25519) ||
                (algorithm->publickey == QSC_X509_PUBLIC_KEY_ALGORITHM_ED448))
            {
                status = qsc_x509_algorithm_identifier_validate(algorithm);

                if (status == QSC_ASN1_STATUS_SUCCESS &&
                    privatekeylen != ((algorithm->publickey == QSC_X509_PUBLIC_KEY_ALGORITHM_ED25519) ?
                        QSC_X509_EDDSA_SEED_SIZE : QSC_X509_ED448_SEED_SIZE))
                {
                    status = QSC_ASN1_STATUS_INVALID_LENGTH;
                }

                if (status == QSC_ASN1_STATUS_SUCCESS && publickeypresent == true &&
                    (publickey == NULL ||
                        publickeylen != ((algorithm->publickey == QSC_X509_PUBLIC_KEY_ALGORITHM_ED25519) ?
                            QSC_X509_EDDSA_PUBLIC_KEY_SIZE : QSC_X509_ED448_PUBLIC_KEY_SIZE)))
                {
                    status = QSC_ASN1_STATUS_INVALID_LENGTH;
                }

                if (status == QSC_ASN1_STATUS_SUCCESS)
                {
                    innerlen = QSC_X509_KEY_WRITE_MAX;
                    status = qsc_x509_write_octet_string(privatekey, privatekeylen, inner, &innerlen);
                }
            }
			else if (algorithm->publickey == QSC_X509_PUBLIC_KEY_ALGORITHM_SLH_DSA)
			{
				size_t publen;

				publen = qsc_x509_pqc_public_key_size(algorithm->pqcparameter);
				status = qsc_x509_algorithm_identifier_validate(algorithm);

				if (status == QSC_ASN1_STATUS_SUCCESS)
				{
					if (privatekey == NULL || publen == 0U || privatekeylen != 2U * publen)
					{
						status = QSC_ASN1_STATUS_INVALID_LENGTH;
					}
					else if (publickeypresent && (publickey == NULL || publickeylen != publen ||
						!qsc_memutils_are_equal(publickey, privatekey + publen, publen)))
					{
						status = QSC_ASN1_STATUS_INVALID_ENCODING;
					}
					else
					{
						/* RFC 9909: the outer OCTET STRING directly contains the raw private key. */
						qsc_memutils_copy(inner, privatekey, privatekeylen);
						innerlen = privatekeylen;
					}
				}
			}
            else if (algorithm->publickey == QSC_X509_PUBLIC_KEY_ALGORITHM_ML_DSA)
            {
                status = x509_keywrite_validate_ml_dsa_material(algorithm, privatekey, privatekeylen, publickey, publickeylen, publickeypresent);

                if ((status == QSC_ASN1_STATUS_SUCCESS) && (privatekeylen > QSC_X509_KEY_WRITE_MAX))
                {
                    status = QSC_ASN1_STATUS_BUFFER_TOO_SMALL;
                }

                if (status == QSC_ASN1_STATUS_SUCCESS)
                {
                    innerlen = QSC_X509_KEY_WRITE_MAX;
                    status = qsc_x509_write_octet_string(privatekey, privatekeylen, inner, &innerlen);
                }
            }
            else if (algorithm->publickey == QSC_X509_PUBLIC_KEY_ALGORITHM_ML_KEM)
            {
                status = x509_keywrite_validate_ml_kem_material(algorithm, privatekey, privatekeylen, publickey, publickeylen, publickeypresent);

                if ((status == QSC_ASN1_STATUS_SUCCESS) && (privatekeylen > QSC_X509_KEY_WRITE_MAX))
                {
                    status = QSC_ASN1_STATUS_BUFFER_TOO_SMALL;
                }

                if (status == QSC_ASN1_STATUS_SUCCESS)
                {
                    innerlen = QSC_X509_KEY_WRITE_MAX;
                    status = qsc_x509_write_octet_string(privatekey, privatekeylen, inner, &innerlen);
                }
            }
            else
            {
                status = QSC_ASN1_STATUS_UNSUPPORTED;
            }

            if (status == QSC_ASN1_STATUS_SUCCESS)
            {
                alglen = sizeof(algbuf);
                status = qsc_x509_write_algorithm_identifier(encalg, algbuf, &alglen);
            }

            if (status == QSC_ASN1_STATUS_SUCCESS)
            {
                len = QSC_X509_KEY_WRITE_MAX - pos;
                status = qsc_x509_write_integer(version, sizeof(version), content + pos, &len);
            }

            if (status == QSC_ASN1_STATUS_SUCCESS)
            {
                pos += len;

                if ((QSC_X509_KEY_WRITE_MAX - pos) < alglen)
                {
                    status = QSC_ASN1_STATUS_BUFFER_TOO_SMALL;
                }
                else
                {
                    qsc_memutils_copy(content + pos, algbuf, alglen);
                    pos += alglen;
                    len = QSC_X509_KEY_WRITE_MAX - pos;
                    status = qsc_x509_write_octet_string(inner, innerlen, content + pos, &len);
                }
            }

            if (status == QSC_ASN1_STATUS_SUCCESS)
            {
                pos += len;
            }

            if ((status == QSC_ASN1_STATUS_SUCCESS) && (publickeypresent == true) && (algorithm->publickey != QSC_X509_PUBLIC_KEY_ALGORITHM_EC))
            {
                size_t fieldlen;

                bitstr = (uint8_t*)qsc_memutils_malloc(publickeylen + 1U);

                if (bitstr == (uint8_t*)NULL)
                {
                    status = QSC_ASN1_STATUS_FAILURE;
                }
                else
                {
                    bitstr[0U] = 0U;
                    qsc_memutils_copy(bitstr + 1U, publickey, publickeylen);
                    fieldlen = QSC_X509_KEY_WRITE_MAX - pos;
                    status = qsc_x509_write_raw(QSC_ENCODING_BER_CLASS_CONTEXT_SPECIFIC, false, 1U, bitstr, publickeylen + 1U, content + pos, &fieldlen);

                    if (status == QSC_ASN1_STATUS_SUCCESS)
                    {
                        pos += fieldlen;
                    }
                }
            }

            if (status == QSC_ASN1_STATUS_SUCCESS)
            {
                status = qsc_x509_write_sequence(content, pos, output, outputlen);
            }
        }
    }

    if (bitstr != (uint8_t*)NULL)
    {
        qsc_memutils_secure_erase(bitstr, publickeylen + 1U);
        qsc_memutils_alloc_free(bitstr);
    }

    if (inner != (uint8_t*)NULL)
    {
        qsc_memutils_secure_erase(inner, QSC_X509_KEY_WRITE_MAX);
        qsc_memutils_alloc_free(inner);
    }

    if (content != (uint8_t*)NULL)
    {
        qsc_memutils_secure_erase(content, QSC_X509_KEY_WRITE_MAX);
        qsc_memutils_alloc_free(content);
    }

    return status;
}

qsc_asn1_status qsc_x509_private_key_encode_pkcs8_pem_ex(const qsc_x509_algorithm_identifier* algorithm, const uint8_t* privatekey, size_t privatekeylen,
    const uint8_t* publickey, size_t publickeylen, bool publickeypresent, char* output, size_t* outputlen)
{
    QSC_ASSERT(algorithm != NULL);
    QSC_ASSERT(outputlen != NULL);

    uint8_t* der;
    size_t derlen;
    qsc_asn1_status status;

    der = (uint8_t*)NULL;

    if ((algorithm != NULL) && (outputlen != NULL))
    {
        der = (uint8_t*)qsc_memutils_malloc(QSC_X509_KEY_WRITE_MAX);

        if (der == (uint8_t*)NULL)
        {
            status = QSC_ASN1_STATUS_FAILURE;
        }
        else
        {
            qsc_memutils_clear(der, QSC_X509_KEY_WRITE_MAX);
            derlen = QSC_X509_KEY_WRITE_MAX;
            status = qsc_x509_private_key_encode_pkcs8_der_ex(algorithm, privatekey, privatekeylen, publickey, publickeylen, publickeypresent, der, &derlen);

            if (status == QSC_ASN1_STATUS_SUCCESS)
            {
                status = x509_keywrite_encode_pem_label(QSC_X509_PEM_PKCS8_LABEL, der, derlen, output, outputlen);
            }
        }
    }
    else
    {
        status = QSC_ASN1_STATUS_INVALID_INPUT;
    }

    if (der != (uint8_t*)NULL)
    {
        qsc_memutils_secure_erase(der, QSC_X509_KEY_WRITE_MAX);
        qsc_memutils_alloc_free(der);
    }

    return status;
}

qsc_asn1_status qsc_x509_private_key_encode_pkcs8_ml_dsa_der(qsc_x509_pqc_parameter_set parameter, const uint8_t* privatekey, size_t privatekeylen,
    const uint8_t* publickey, size_t publickeylen, bool publickeypresent, uint8_t* output, size_t* outputlen)
{
    QSC_ASSERT(outputlen != NULL);

    qsc_x509_algorithm_identifier algorithm = { 0 };
    qsc_asn1_status status;

    if (outputlen != NULL)
    {
        algorithm.publickey = QSC_X509_PUBLIC_KEY_ALGORITHM_ML_DSA;
        algorithm.pqcparameter = parameter;

        status = qsc_x509_private_key_encode_pkcs8_der_ex(&algorithm, privatekey, privatekeylen, publickey,
            publickeylen, publickeypresent, output, outputlen);
    }
    else
    {
        status = QSC_ASN1_STATUS_INVALID_INPUT;
    }

    return status;
}

qsc_asn1_status qsc_x509_private_key_encode_pkcs8_ml_dsa_pem(qsc_x509_pqc_parameter_set parameter, const uint8_t* privatekey, size_t privatekeylen,
    const uint8_t* publickey, size_t publickeylen, bool publickeypresent, char* output, size_t* outputlen)
{
    QSC_ASSERT(outputlen != NULL);

    qsc_x509_algorithm_identifier algorithm = { 0 };
    qsc_asn1_status status;

    if (outputlen != NULL)
    {
        algorithm.publickey = QSC_X509_PUBLIC_KEY_ALGORITHM_ML_DSA;
        algorithm.pqcparameter = parameter;

        status = qsc_x509_private_key_encode_pkcs8_pem_ex(&algorithm, privatekey, privatekeylen, publickey, publickeylen, publickeypresent, output, outputlen);
    }
    else
    {
        status = QSC_ASN1_STATUS_INVALID_INPUT;
    }

    return status;
}

qsc_asn1_status qsc_x509_private_key_encode_pkcs8_ml_kem_der(qsc_x509_pqc_parameter_set parameter, const uint8_t* privatekey, size_t privatekeylen,
    const uint8_t* publickey, size_t publickeylen, bool publickeypresent, uint8_t* output, size_t* outputlen)
{
    QSC_ASSERT(outputlen != NULL);

    qsc_x509_algorithm_identifier algorithm = { 0 };
    qsc_asn1_status status;

    if (outputlen != NULL)
    {
        algorithm.publickey = QSC_X509_PUBLIC_KEY_ALGORITHM_ML_KEM;
        algorithm.pqcparameter = parameter;

        status = qsc_x509_private_key_encode_pkcs8_der_ex(&algorithm, privatekey, privatekeylen, publickey,
            publickeylen, publickeypresent, output, outputlen);
    }
    else
    {
        status = QSC_ASN1_STATUS_INVALID_INPUT;
    }

    return status;
}

qsc_asn1_status qsc_x509_private_key_encode_pkcs8_ml_kem_pem(qsc_x509_pqc_parameter_set parameter, const uint8_t* privatekey, size_t privatekeylen,
    const uint8_t* publickey, size_t publickeylen, bool publickeypresent, char* output, size_t* outputlen)
{
    QSC_ASSERT(outputlen != NULL);

    qsc_x509_algorithm_identifier algorithm = { 0 };
    qsc_asn1_status status;

    if (outputlen != NULL)
    {
        algorithm.publickey = QSC_X509_PUBLIC_KEY_ALGORITHM_ML_KEM;
        algorithm.pqcparameter = parameter;
        status = qsc_x509_private_key_encode_pkcs8_pem_ex(&algorithm, privatekey, privatekeylen, publickey, publickeylen, publickeypresent, output, outputlen);
    }
    else
    {
        status = QSC_ASN1_STATUS_INVALID_INPUT;
    }

    return status;
}

/* \endcond DOXYGEN_NO_DOCUMENT */

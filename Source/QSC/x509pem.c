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

#include "x509pem.h"
#include "encoding.h"
#include "memutils.h"
#include "x509keywrite.h"
#include "x509verify.h"
#include "x509store.h"
#include "x509sigver.h"
#include "stringutils.h"

/* \cond DOXYGEN_NO_DOCUMENT */

#define QSC_X509_PEM_CSR_BEGIN "-----BEGIN CERTIFICATE REQUEST-----"
#define QSC_X509_PEM_CSR_END "-----END CERTIFICATE REQUEST-----"
#define QSC_X509_PEM_CERT_BEGIN "-----BEGIN CERTIFICATE-----"
#define QSC_X509_PEM_CERT_END "-----END CERTIFICATE-----"
#define QSC_X509_PEM_CRL_BEGIN "-----BEGIN X509 CRL-----"
#define QSC_X509_PEM_CRL_END "-----END X509 CRL-----"
#define QSC_X509_PEM_PKCS8_BEGIN "-----BEGIN PRIVATE KEY-----"
#define QSC_X509_PEM_PKCS8_END "-----END PRIVATE KEY-----"
#define QSC_X509_PEM_SPHINCSPLUS_PKCS8_BEGIN "-----BEGIN ML-DSA PRIVATE KEY-----"
#define QSC_X509_PEM_SPHINCSPLUS_PKCS8_END "-----END ML-DSA PRIVATE KEY-----"
#define QSC_X509_PEM_MLKEM_PKCS8_BEGIN "-----BEGIN ML-KEM PRIVATE KEY-----"
#define QSC_X509_PEM_MLKEM_PKCS8_END "-----END ML-KEM PRIVATE KEY-----"
#define QSC_X509_PEM_SEC1_BEGIN "-----BEGIN EC PRIVATE KEY-----"
#define QSC_X509_PEM_SEC1_END "-----END EC PRIVATE KEY-----"
#define QSC_X509_PEM_LABEL_PREFIX "-----BEGIN "

static const char* x509_mem_find(const char* data, size_t datalen, const char* token)
{
    const char* ret;
    size_t toklen;

    ret = NULL;
    toklen = 0U;

    if ((data != NULL) && (token != NULL))
    {
        toklen = qsc_stringutils_string_size(token);

        if ((toklen != 0U) && (toklen <= datalen))
        {
            for (size_t i = 0U; i <= (datalen - toklen); ++i)
            {
                if (qsc_memutils_are_equal((const uint8_t*)(data + i), (const uint8_t*)token, toklen) == true)
                {
                    ret = data + i;
                    break;
                }
            }
        }
    }

    return ret;
}

static bool x509_pem_region_has_nested_begin(const char* begin, size_t regionlen)
{
    const char* next;
    const char* search;
    size_t remain;

    if ((begin == NULL) || (regionlen == 0U))
    {
        return false;
    }

    if (regionlen <= qsc_stringutils_string_size(QSC_X509_PEM_LABEL_PREFIX))
    {
        return false;
    }

    search = begin + qsc_stringutils_string_size(QSC_X509_PEM_LABEL_PREFIX);
    remain = regionlen - qsc_stringutils_string_size(QSC_X509_PEM_LABEL_PREFIX);
    next = x509_mem_find(search, remain, QSC_X509_PEM_LABEL_PREFIX);

    return (next != NULL);
}

static const char* x509_find_begin_label(const char* pem, size_t pemlen, const char* label)
{
    return x509_mem_find(pem, pemlen, label);
}

static const char* x509_find_end_label(const char* pem, size_t pemlen, const char* label)
{
    return x509_mem_find(pem, pemlen, label);
}



static qsc_asn1_status x509_find_pem_region(const char* pem, size_t pemlen, const char* beginlabel, const char* endlabel, const char** begin, size_t* regionlen)
{
    const char* b;
    const char* e;
    size_t beginlen;
    size_t endlen;
    size_t remain;
    size_t total;

    if (pem == NULL || beginlabel == NULL || endlabel == NULL || begin == NULL || regionlen == NULL || pemlen == 0U)
    {
        return QSC_ASN1_STATUS_INVALID_INPUT;
    }

    beginlen = qsc_stringutils_string_size(beginlabel);
    endlen = qsc_stringutils_string_size(endlabel);

    if ((beginlen == 0U) || (endlen == 0U) || (beginlen > pemlen))
    {
        return QSC_ASN1_STATUS_INVALID_INPUT;
    }

    b = x509_find_begin_label(pem, pemlen, beginlabel);

    if (b == NULL)
    {
        return QSC_ASN1_STATUS_NOT_FOUND;
    }

    remain = pemlen - (size_t)(b - pem);
    e = x509_find_end_label(b, remain, endlabel);

    if ((e == NULL) || (e < b) || ((size_t)(e - b) > remain) || (endlen > (remain - (size_t)(e - b))))
    {
        return QSC_ASN1_STATUS_INVALID_ENCODING;
    }

    total = (size_t)(e - b) + endlen;

    if ((total == 0U) || (total > remain))
    {
        return QSC_ASN1_STATUS_INVALID_ENCODING;
    }

    if (x509_pem_region_has_nested_begin(b, total) == true)
    {
        return QSC_ASN1_STATUS_INVALID_ENCODING;
    }

    *begin = b;
    *regionlen = total;

    return QSC_ASN1_STATUS_SUCCESS;
}

static qsc_asn1_status x509_find_private_key_region(const char* pem, size_t pemlen, const char** begin, size_t* regionlen)
{
    qsc_asn1_status status;

    status = x509_find_pem_region(pem, pemlen, QSC_X509_PEM_PKCS8_BEGIN, QSC_X509_PEM_PKCS8_END, begin, regionlen);

    if (status != QSC_ASN1_STATUS_SUCCESS)
    {
        status = x509_find_pem_region(pem, pemlen, QSC_X509_PEM_SPHINCSPLUS_PKCS8_BEGIN, QSC_X509_PEM_SPHINCSPLUS_PKCS8_END, begin, regionlen);
    }

    if (status != QSC_ASN1_STATUS_SUCCESS)
    {
        status = x509_find_pem_region(pem, pemlen, QSC_X509_PEM_MLKEM_PKCS8_BEGIN, QSC_X509_PEM_MLKEM_PKCS8_END, begin, regionlen);
    }

    return status;
}

/*!
 * \brief Decode one certificate block and transfer the DER allocation to the certificate.
 * \param begin: Borrowed text starting at the certificate boundary.
 * \param length: PEM block length in bytes.
 * \param certificate: Initialized destination under exclusive access. Release with qsc_x509_certificate_clear().
 * \return ASN.1 status from PEM or DER decoding. Temporary storage is released on error.
 */
static qsc_asn1_status x509_decode_pem_region(const char* begin, size_t length, qsc_x509_certificate* certificate)
{
	uint8_t* der;
	size_t derlen;
	qsc_asn1_status status;

	if (x509_pem_region_has_nested_begin(begin, length))
	{
		return QSC_ASN1_STATUS_INVALID_ENCODING;
	}

	status = qsc_x509_pem_decode_der_alloc(begin, length, &der, &derlen);

	if (status == QSC_ASN1_STATUS_SUCCESS)
	{
		status = qsc_x509_certificate_decode_der(der, derlen, certificate);

		if (status == QSC_ASN1_STATUS_SUCCESS)
		{
			certificate->derowned = true;
		}
		else
		{
			qsc_memutils_alloc_free(der);
		}
	}

	return status;
}

/*!
 * \brief Encode a bounded DER object with the supplied PEM label and 64-column payload lines.
 * \param label: NUL-terminated internal label, used in both boundary lines.
 * \param der: Borrowed binary object.
 * \param derlen: DER length in bytes.
 * \param pem: Destination text buffer, or NULL for a sizing query.
 * \param pemlen: Capacity on entry and required or written size including the terminator on return from sizing or encoding.
 * \return Success, invalid input, size limit, short buffer or encoding failure.
 */
static qsc_asn1_status x509_encode_pem_label(const char* label, const uint8_t* der, size_t derlen, char* pem, size_t* pemlen)
{
	size_t b64len;
	size_t required;

	if (der == NULL || derlen == 0U || label == NULL || pemlen == NULL)
	{
		return QSC_ASN1_STATUS_INVALID_INPUT;
	}

	if (derlen > QSC_X509_PEM_BINARY_MAX)
	{
		return QSC_ASN1_STATUS_OUT_OF_RANGE;
	}

	b64len = ((derlen + 2U) / 3U) * 4U;
	required = b64len + ((b64len + 63U) / 64U) + 2U * qsc_stringutils_string_size(label) +
		sizeof("-----BEGIN -----\n") - 1U + sizeof("-----END -----\n");

	if (pem == NULL || *pemlen < required)
	{
		*pemlen = required;
		return QSC_ASN1_STATUS_BUFFER_TOO_SMALL;
	}

	if (qsc_encoding_pem_encode(label, pem, *pemlen, der, derlen) == false)
	{
		return QSC_ASN1_STATUS_FAILURE;
	}

	*pemlen = required;
	return QSC_ASN1_STATUS_SUCCESS;
}

qsc_asn1_status qsc_x509_certificate_decode_pem(const char* pem, size_t pemlen, qsc_x509_certificate* certificate)
{
    QSC_ASSERT(pem != NULL);
    QSC_ASSERT(certificate != NULL);

    const char* begin = NULL;
    const char* end = NULL;
    size_t regionlen = 0U;

    if ((pem == NULL) || (certificate == NULL))
    {
        return QSC_ASN1_STATUS_INVALID_INPUT;
    }

    begin = x509_find_begin_label(pem, pemlen, QSC_X509_PEM_CERT_BEGIN);
    end = x509_find_end_label(pem, pemlen, QSC_X509_PEM_CERT_END);

    if ((begin == NULL) || (end == NULL) || (end <= begin))
    {
        return QSC_ASN1_STATUS_NOT_FOUND;
    }

    regionlen = (size_t)((end - begin) + qsc_stringutils_string_size(QSC_X509_PEM_CERT_END));

    if (((size_t)(begin - pem) >= pemlen) || (regionlen > (pemlen - (size_t)(begin - pem))))
    {
        return QSC_ASN1_STATUS_INVALID_ENCODING;
    }

    return x509_decode_pem_region(begin, regionlen, certificate);
}

/*!
 * \brief Decode certificate blocks directly into initialized certificate or anchor slots.
 * \param pem: Borrowed PEM text.
 * \param pemlen: Available bytes.
 * \param certificates: Empty certificate slots when anchors is NULL.
 * \param anchors: Empty trust-anchor slots when certificates is NULL.
 * \param certcount: Maximum slot count.
 * \param decoded: Receives zero on failure. All newly decoded entries are then released.
 * \return DER decoding status or a count-limit error.
 */
static qsc_asn1_status x509_decode_bundle(const char* pem, size_t pemlen, qsc_x509_certificate* certificates,
	qsc_x509_trust_anchor* anchors, size_t certcount, size_t* decoded)
{
	const char* cur = NULL;
	size_t count = 0U;
	qsc_asn1_status status = QSC_ASN1_STATUS_NOT_FOUND;

	if (decoded == NULL)
	{
		return QSC_ASN1_STATUS_INVALID_INPUT;
	}

	*decoded = 0U;

	if (pem == NULL || (certificates == NULL) == (anchors == NULL))
	{
		return QSC_ASN1_STATUS_INVALID_INPUT;
	}

	cur = pem;

	while (cur < (pem + pemlen))
	{
		const char* begin = NULL;
		const char* end = NULL;
		size_t regionlen = 0U;

		begin = x509_find_begin_label(cur, (size_t)((pem + pemlen) - cur), QSC_X509_PEM_CERT_BEGIN);

		if (begin == NULL)
		{
			break;
		}

		end = x509_find_end_label(begin, (size_t)((pem + pemlen) - begin), QSC_X509_PEM_CERT_END);

		if (end == NULL)
		{
			status = QSC_ASN1_STATUS_INVALID_ENCODING;
			break;
		}

		if (count >= certcount)
		{
			status = QSC_ASN1_STATUS_BUFFER_TOO_SMALL;
			break;
		}

		regionlen = (size_t)((end - begin) + qsc_stringutils_string_size(QSC_X509_PEM_CERT_END));

		if (regionlen > (size_t)((pem + pemlen) - begin))
		{
			status = QSC_ASN1_STATUS_INVALID_ENCODING;
			break;
		}

		status = x509_decode_pem_region(begin, regionlen, anchors == NULL ? &certificates[count] : &anchors[count].certificate);

		if (status != QSC_ASN1_STATUS_SUCCESS)
		{
			break;
		}

		count += 1U;
		cur = end + qsc_stringutils_string_size(QSC_X509_PEM_CERT_END);
	}

	if (status != QSC_ASN1_STATUS_SUCCESS)
	{
		size_t i;

		for (i = 0U; i < count; ++i)
		{
			qsc_x509_certificate_free(anchors == NULL ? &certificates[i] : &anchors[i].certificate);
		}

		*decoded = 0U;
		return status;
	}

	*decoded = count;

	return (count == 0U) ? QSC_ASN1_STATUS_NOT_FOUND : QSC_ASN1_STATUS_SUCCESS;
}

/*!
 * \brief Decode a PEM certificate bundle into a chain object.
 * \param pem: [const] The PEM bundle text.
 * \param pemlen: The length of the PEM bundle in bytes.
 * \param certificates: [struct] The caller-supplied certificate storage array.
 * \param certcount: The number of certificate elements available in \p certificates.
 * \param chain: [struct] The destination certificate chain object.
 * \return [enum] Returns a qsc_asn1_status code.
 */
qsc_asn1_status qsc_x509_chain_decode_pem_bundle(const char* pem, size_t pemlen, qsc_x509_certificate* certificates, size_t certcount, qsc_x509_chain* chain)
{
	if (chain == NULL || certificates == NULL)
	{
		return QSC_ASN1_STATUS_INVALID_INPUT;
	}

	chain->certificates = certificates;
	return x509_decode_bundle(pem, pemlen, certificates, NULL, certcount, &chain->count);
}

/*!
 * \brief Load a PEM trust-anchor bundle into a certificate store.
 * \param pem: [const] The PEM bundle text.
 * \param pemlen: The length of the PEM bundle in bytes.
 * \param anchors: [struct] The caller-supplied trust-anchor storage array.
 * \param anchorcount: The number of trust-anchor elements available in \p anchors.
 * \param store: [struct] The destination certificate store object.
 * \return [enum] Returns a qsc_asn1_status code.
 */
qsc_asn1_status qsc_x509_store_load_pem_bundle(const char* pem, size_t pemlen, qsc_x509_trust_anchor* anchors, size_t anchorcount, qsc_x509_store* store)
{
	QSC_ASSERT(pem != NULL);
	QSC_ASSERT(anchors != NULL);
	QSC_ASSERT(store != NULL);

	size_t count = 0U;
	size_t i = 0U;
	qsc_asn1_status status = QSC_ASN1_STATUS_SUCCESS;

	if ((pem == NULL) || (anchors == NULL) || (store == NULL))
	{
		return QSC_ASN1_STATUS_INVALID_INPUT;
	}

	qsc_x509_store_initialize(store, anchors, anchorcount);
	status = x509_decode_bundle(pem, pemlen, NULL, anchors, anchorcount, &count);

	if (status == QSC_ASN1_STATUS_SUCCESS)
	{
		for (i = 0U; i < count; ++i)
		{
			qsc_x509_verify_state verifystate = { 0 };
			anchors[i].selfsigned = qsc_x509_certificate_is_self_signed(&anchors[i].certificate, qsc_x509_qsc_signature_verify, &verifystate);
		}

		store->anchors = anchors;
		store->count = count;
	}

	return status;
}

/*!
 * \brief Decode a CRL from a PEM bundle.
 * \param pem: [const] The PEM bundle text.
 * \param pemlen: The length of the PEM bundle in bytes.
 * \param crl: [struct] The destination CRL object.
 * \return [enum] Returns a qsc_asn1_status code.
 */
qsc_asn1_status qsc_x509_crl_decode_pem(const char* pem, size_t pemlen, qsc_x509_crl* crl)
{
	const char* begin;
	size_t length;
	uint8_t* der;
	size_t derlen;
	qsc_asn1_status status;

	if (crl == NULL)
	{
		return QSC_ASN1_STATUS_INVALID_INPUT;
	}

	status = x509_find_pem_region(pem, pemlen, QSC_X509_PEM_CRL_BEGIN, QSC_X509_PEM_CRL_END, &begin, &length);

	if (status == QSC_ASN1_STATUS_SUCCESS)
	{
		status = qsc_x509_pem_decode_der_alloc(begin, length, &der, &derlen);

		if (status == QSC_ASN1_STATUS_SUCCESS)
		{
			status = qsc_x509_crl_decode_der(der, derlen, crl);
			qsc_memutils_alloc_free(der);
		}
	}

	return status;
}

void qsc_x509_chain_free(qsc_x509_chain* chain)
{
    QSC_ASSERT(chain != NULL);

    size_t i;

    if (chain != (qsc_x509_chain*)NULL && chain->certificates != (qsc_x509_certificate*)NULL)
    {
        for (i = 0U; i < chain->count; ++i)
        {
            qsc_x509_certificate_free(&chain->certificates[i]);
        }

        chain->count = 0U;
    }
}

void qsc_x509_store_free(qsc_x509_store* store)
{
    QSC_ASSERT(store != NULL);

    size_t i;

    if (store != (qsc_x509_store*)NULL && store->anchors != (qsc_x509_trust_anchor*)NULL)
    {
        for (i = 0U; i < store->count; ++i)
        {
            qsc_x509_certificate_free(&store->anchors[i].certificate);
            store->anchors[i].selfsigned = false;
        }

        store->count = 0U;
    }
}

qsc_asn1_status qsc_x509_pem_encode_certificate(const uint8_t* der, size_t derlen, char* pem, size_t* pemlen)
{
    return x509_encode_pem_label("CERTIFICATE", der, derlen, pem, pemlen);
}

qsc_asn1_status qsc_x509_pem_encode_crl(const uint8_t* der, size_t derlen, char* pem, size_t* pemlen)
{
    return x509_encode_pem_label("X509 CRL", der, derlen, pem, pemlen);
}

/*!
 * \brief Decode a CSR from a PEM bundle.
 * \param pem: [const] The PEM bundle text.
 * \param pemlen: The length of the PEM bundle in bytes.
 * \param csr: [struct] The destination CSR object.
 * \return [enum] Returns a qsc_asn1_status code.
 */
qsc_asn1_status qsc_x509_csr_decode_pem_from_bundle(const char* pem, size_t pemlen, qsc_x509_csr* csr)
{
	const char* begin;
	size_t length;
	uint8_t* der;
	size_t derlen;
	qsc_asn1_status status;

	if (csr == NULL)
	{
		return QSC_ASN1_STATUS_INVALID_INPUT;
	}

	status = x509_find_pem_region(pem, pemlen, QSC_X509_PEM_CSR_BEGIN, QSC_X509_PEM_CSR_END, &begin, &length);

	if (status == QSC_ASN1_STATUS_NOT_FOUND)
	{
		status = x509_find_pem_region(pem, pemlen, "-----BEGIN NEW CERTIFICATE REQUEST-----", "-----END NEW CERTIFICATE REQUEST-----", &begin, &length);
	}

	if (status == QSC_ASN1_STATUS_SUCCESS)
	{
		status = qsc_x509_pem_decode_der_alloc(begin, length, &der, &derlen);

		if (status == QSC_ASN1_STATUS_SUCCESS)
		{
			status = qsc_x509_csr_decode_der(csr, der, derlen);
			qsc_memutils_alloc_free(der);
		}
	}

	return status;
}

qsc_asn1_status qsc_x509_pem_encode_csr(const uint8_t* der, size_t derlen, char* pem, size_t* pemlen)
{
    return qsc_x509_csr_encode_pem(der, derlen, pem, pemlen);
}

/*!
 * \brief Decode a SEC 1 private key from a PEM bundle.
 * \param pem: [const] The PEM bundle text.
 * \param pemlen: The length of the PEM bundle in bytes.
 * \param key: [struct] The destination private-key object.
 * \return [enum] Returns a qsc_asn1_status code.
 */
qsc_asn1_status qsc_x509_private_key_decode_sec1_pem_from_bundle(const char* pem, size_t pemlen, qsc_x509_private_key* key)
{
	QSC_ASSERT(pem != NULL);
	QSC_ASSERT(key != NULL);

	const char* begin;
	size_t regionlen;

	if (pem == NULL || key == NULL)
	{
		return QSC_ASN1_STATUS_INVALID_INPUT;
	}

	if (x509_find_pem_region(pem, pemlen, QSC_X509_PEM_SEC1_BEGIN, QSC_X509_PEM_SEC1_END, &begin, &regionlen) != QSC_ASN1_STATUS_SUCCESS)
	{
		return QSC_ASN1_STATUS_NOT_FOUND;
	}

	return qsc_x509_private_key_decode_sec1_pem(begin, regionlen, key);
}

/*!
 * \brief Decode a PKCS #8 private key from a PEM bundle.
 * \param pem: [const] The PEM bundle text.
 * \param pemlen: The length of the PEM bundle in bytes.
 * \param key: [struct] The destination private-key object.
 * \return [enum] Returns a qsc_asn1_status code.
 */
qsc_asn1_status qsc_x509_private_key_decode_pkcs8_pem_from_bundle(const char* pem, size_t pemlen, qsc_x509_private_key* key)
{
	QSC_ASSERT(pem != NULL);
	QSC_ASSERT(key != NULL);

	const char* begin;
	size_t regionlen;

	if (pem == NULL || key == NULL)
	{
		return QSC_ASN1_STATUS_INVALID_INPUT;
	}

	if (x509_find_private_key_region(pem, pemlen, &begin, &regionlen) != QSC_ASN1_STATUS_SUCCESS)
	{
		return QSC_ASN1_STATUS_NOT_FOUND;
	}

	return qsc_x509_private_key_decode_pkcs8_pem(begin, regionlen, key);
}

qsc_asn1_status qsc_x509_private_key_decode_pem_from_bundle(const char* pem, size_t pemlen, qsc_x509_private_key* key)
{
    QSC_ASSERT(pem != NULL);
    QSC_ASSERT(key != NULL);

    qsc_asn1_status status;

    status = qsc_x509_private_key_decode_pkcs8_pem_from_bundle(pem, pemlen, key);

    if (status == QSC_ASN1_STATUS_NOT_FOUND)
    {
        status = qsc_x509_private_key_decode_sec1_pem_from_bundle(pem, pemlen, key);
    }

    return status;
}

/*!
 * \brief Decode a PKCS #8 private key from a PEM bundle into caller-supplied buffers.
 * \param pem: [const] The PEM bundle text.
 * \param pemlen: The length of the PEM bundle in bytes.
 * \param algorithm: [struct] The destination algorithm identifier.
 * \param privatekey: The destination private key buffer.
 * \param privatekeycapacity: The capacity of the private key buffer in bytes.
 * \param privatekeylen: The number of bytes written to the private key buffer.
 * \param publickey: The destination public key buffer.
 * \param publickeycapacity: The capacity of the public key buffer in bytes.
 * \param publickeylen: The number of bytes written to the public key buffer.
 * \param publickeypresent: Indicates whether a public key was present in the decoded object.
 * \return [enum] Returns a qsc_asn1_status code.
 */
qsc_asn1_status qsc_x509_private_key_decode_pkcs8_pem_ex_from_bundle(const char* pem, size_t pemlen, qsc_x509_algorithm_identifier* algorithm, uint8_t* privatekey,
	size_t privatekeycapacity, size_t* privatekeylen, uint8_t* publickey, size_t publickeycapacity, size_t* publickeylen, bool* publickeypresent)
{
	QSC_ASSERT(pem != NULL);
	QSC_ASSERT(algorithm != NULL);
	QSC_ASSERT(privatekey != NULL);
	QSC_ASSERT(privatekeylen != NULL);

	const char* begin;
	size_t regionlen;

	if (pem == NULL || algorithm == NULL || privatekey == NULL || privatekeylen == NULL)
	{
		return QSC_ASN1_STATUS_INVALID_INPUT;
	}

	if (x509_find_private_key_region(pem, pemlen, &begin, &regionlen) != QSC_ASN1_STATUS_SUCCESS)
	{
		return QSC_ASN1_STATUS_NOT_FOUND;
	}

	return qsc_x509_private_key_decode_pkcs8_pem_ex(begin, regionlen, algorithm, privatekey, privatekeycapacity, privatekeylen, publickey, publickeycapacity, publickeylen, publickeypresent);
}

qsc_asn1_status qsc_x509_pem_encode_private_key_pkcs8(const uint8_t* der, size_t derlen, char* pem, size_t* pemlen)
{
    return x509_encode_pem_label("PRIVATE KEY", der, derlen, pem, pemlen);
}

qsc_asn1_status qsc_x509_pem_encode_private_key_sec1(const uint8_t* der, size_t derlen, char* pem, size_t* pemlen)
{
    return x509_encode_pem_label("EC PRIVATE KEY", der, derlen, pem, pemlen);
}

qsc_asn1_status qsc_x509_pem_encode_private_key_pkcs8_from_key(const qsc_x509_private_key* key, bool includepublickey, char* pem, size_t* pemlen)
{
    return qsc_x509_private_key_encode_pkcs8_pem(key, includepublickey, pem, pemlen);
}

qsc_asn1_status qsc_x509_pem_encode_private_key_sec1_from_key(const qsc_x509_private_key* key, bool includeparameters, bool includepublickey, char* pem, size_t* pemlen)
{
    return qsc_x509_private_key_encode_sec1_pem(key, includeparameters, includepublickey, pem, pemlen);
}

/*!
 * \brief Decode one bounded PEM region into exact-length owned DER storage.
 * \param pem: Borrowed PEM bytes, optionally NUL-terminated.
 * \param pemlen: Available input bytes including any optional terminator.
 * \param der: Receives an independent QSC allocation, or NULL on error. Erase secret DER before release.
 * \param derlen: Receives the allocated byte length, or zero on error.
 * \return Success, invalid encoding, size limit or allocation failure. Calls share no mutable state.
 */
qsc_asn1_status qsc_x509_pem_decode_der_alloc(const char* pem, size_t pemlen, uint8_t** der, size_t* derlen)
{
	size_t chars = 0U;
	size_t padding = 0U;
	size_t capacity;
	size_t decoded = 0U;
	uint8_t* buffer;
	bool label = false;
	bool start = true;

	if (der == NULL || derlen == NULL)
	{
		return QSC_ASN1_STATUS_INVALID_INPUT;
	}

	*der = NULL;
	*derlen = 0U;

	if (pem == NULL || pemlen == 0U || pemlen > QSC_X509_PEM_TEXT_MAX)
	{
		return QSC_ASN1_STATUS_INVALID_LENGTH;
	}

	if (pem[pemlen - 1U] == '\0')
	{
		--pemlen;
	}

	for (size_t i = 0U; i < pemlen; ++i)
	{
		char ch = pem[i];

		if (ch == '\0')
		{
			return QSC_ASN1_STATUS_INVALID_ENCODING;
		}

		if (start)
		{
			label = (ch == '-');
		}

		start = (ch == '\n');

		if (label == false && start == false && ch != '\r' && ch != '\t' && ch != ' ')
		{
			++chars;

			if (ch == '=')
			{
				++padding;
			}
		}
	}

	if (chars < 4U || chars % 4U != 0U || padding > 2U)
	{
		return QSC_ASN1_STATUS_INVALID_ENCODING;
	}

	capacity = (chars / 4U) * 3U - padding;

	if (capacity > QSC_X509_PEM_DER_MAX)
	{
		return QSC_ASN1_STATUS_OUT_OF_RANGE;
	}

	buffer = (uint8_t*)qsc_memutils_malloc(capacity);

	if (buffer == NULL)
	{
		return QSC_ASN1_STATUS_FAILURE;
	}

	if (qsc_encoding_pem_decode(pem, pemlen, buffer, capacity, &decoded) == false || decoded != capacity)
	{
		qsc_memutils_secure_erase(buffer, capacity);
		qsc_memutils_alloc_free(buffer);
		return QSC_ASN1_STATUS_INVALID_ENCODING;
	}

	*der = buffer;
	*derlen = decoded;
	return QSC_ASN1_STATUS_SUCCESS;
}

/* \endcond DOXYGEN_NO_DOCUMENT */

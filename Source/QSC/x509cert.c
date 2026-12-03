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

#include "x509cert.h"
#include "x509name.h"
#include "x509time.h"
#include "x509spki.h"
#include "x509sig.h"
#include "asn1.h"
#include "encoding.h"
#include "memutils.h"

/* \cond DOXYGEN_NO_DOCUMENT */

#define QSC_ASN1_CLASS_UNIVERSAL 0x00U
#define QSC_ASN1_CLASS_CONTEXT 0x80U
#define QSC_ASN1_TAG_BOOLEAN 1U
#define QSC_ASN1_TAG_INTEGER 2U
#define QSC_ASN1_TAG_BIT_STRING 3U
#define QSC_ASN1_TAG_SEQUENCE 16U

/*!
 * \brief Release owned DER and any separately owned signature and invalidate their views.
 * \param certificate: Initialized certificate under exclusive access. Borrowed backing remains the responsibility of its owner.
 */
static void x509_certificate_release_preserved_der(qsc_x509_certificate* certificate)
{
	if (certificate != (qsc_x509_certificate*)NULL)
	{
		if ((certificate->derowned == true) && (certificate->der != (const uint8_t*)NULL))
		{
			qsc_memutils_secure_erase((uint8_t*)certificate->der, certificate->derlen);
			qsc_memutils_alloc_free((void*)certificate->der);
		}

		if (certificate->signaturestorage == QSC_X509_STORAGE_CLASS_OWNED && certificate->signature != NULL)
		{
			qsc_memutils_alloc_free((void*)certificate->signature);
		}

		certificate->signature = NULL;
		certificate->signaturelen = 0U;
		certificate->signaturestorage = QSC_X509_STORAGE_CLASS_NONE;
		certificate->tbsdata = (const uint8_t*)NULL;
		certificate->tbsdatalen = 0U;
		certificate->der = (const uint8_t*)NULL;
		certificate->derlen = 0U;
		certificate->derowned = false;
	}
}

static qsc_asn1_status x509_require_sequence(const qsc_encoding_ber_element* element)
{
	qsc_asn1_status status;

	status = qsc_asn1_require_tag(element, QSC_ASN1_CLASS_UNIVERSAL, true, QSC_ASN1_TAG_SEQUENCE);

	return status;
}

/**
 * \brief Locate the exact TBSCertificate DER region in a validated certificate.
 * \details This function is called only after a complete strict-DER tree has
 * been decoded. The outer certificate and TBS fields are DER SEQUENCEs, so
 * both tags have the canonical one-byte value 0x30. The returned region is
 * borrowed from the input and remains valid while the input remains alive.
 * \param der Complete, previously validated certificate DER buffer.
 * \param derlen Size of the certificate DER buffer in bytes.
 * \param tbs Receives a borrowed pointer to the first child DER element.
 * \param tbslen Receives the full encoded size of that child in bytes.
 * \return SUCCESS when the child fits exactly within its validated parent;
 * INVALID_INPUT, INVALID_TAG, or INVALID_LENGTH otherwise.
 * \note Does not allocate memory or modify the input; no shared state.
 */
static qsc_asn1_status x509_get_validated_tbs_region(const uint8_t* der, size_t derlen, const uint8_t** tbs, size_t* tbslen)
{
	qsc_asn1_status status;
	size_t contentlen;
	size_t lengthlen;
	size_t pos;
	bool indefinite;

	status = QSC_ASN1_STATUS_INVALID_INPUT;

	if (der != (const uint8_t*)NULL && derlen >= 4U && tbs != (const uint8_t**)NULL && tbslen != (size_t*)NULL)
	{
		*tbs = (const uint8_t*)NULL;
		*tbslen = 0U;
		status = QSC_ASN1_STATUS_INVALID_TAG;

		if (der[0U] == 0x30U)
		{
			status = QSC_ASN1_STATUS_INVALID_LENGTH;
			lengthlen = qsc_encoding_ber_decode_length(der + 1U, derlen - 1U, &contentlen, &indefinite);

			if (lengthlen != 0U && indefinite == false && contentlen == (derlen - 1U - lengthlen))
			{
				pos = 1U + lengthlen;

				if (contentlen >= 2U && der[pos] == 0x30U)
				{
					lengthlen = qsc_encoding_ber_decode_length(der + pos + 1U, derlen - pos - 1U, &contentlen, &indefinite);

					if (lengthlen != 0U && indefinite == false && contentlen <= (derlen - pos - 1U - lengthlen))
					{
						*tbs = der + pos;
						*tbslen = 1U + lengthlen + contentlen;
						status = QSC_ASN1_STATUS_SUCCESS;
					}
				}
			}
		}
	}

	return status;
}

static qsc_x509_extension_type x509_extension_type_from_oid(qsc_oid_id id)
{
	qsc_x509_extension_type type;

	type = QSC_X509_EXTENSION_UNKNOWN;

	if (id == QSC_OID_ID_SUBJECT_KEY_IDENTIFIER)
	{
		type = QSC_X509_EXTENSION_SUBJECT_KEY_IDENTIFIER;
	}
	else if (id == QSC_OID_ID_CRL_NUMBER)
	{
		type = QSC_X509_EXTENSION_CRL_NUMBER;
	}
	else if (id == QSC_OID_ID_KEY_USAGE)
	{
		type = QSC_X509_EXTENSION_KEY_USAGE;
	}
	else if (id == QSC_OID_ID_SUBJECT_ALT_NAME)
	{
		type = QSC_X509_EXTENSION_SUBJECT_ALT_NAME;
	}
	else if (id == QSC_OID_ID_ISSUER_ALT_NAME)
	{
		type = QSC_X509_EXTENSION_ISSUER_ALT_NAME;
	}
	else if (id == QSC_OID_ID_BASIC_CONSTRAINTS)
	{
		type = QSC_X509_EXTENSION_BASIC_CONSTRAINTS;
	}
	else if (id == QSC_OID_ID_NAME_CONSTRAINTS)
	{
		type = QSC_X509_EXTENSION_NAME_CONSTRAINTS;
	}
	else if (id == QSC_OID_ID_CRL_DISTRIBUTION_POINTS)
	{
		type = QSC_X509_EXTENSION_CRL_DISTRIBUTION_POINTS;
	}
	else if (id == QSC_OID_ID_CERTIFICATE_POLICIES)
	{
		type = QSC_X509_EXTENSION_CERTIFICATE_POLICIES;
	}
	else if (id == QSC_OID_ID_AUTHORITY_KEY_IDENTIFIER)
	{
		type = QSC_X509_EXTENSION_AUTHORITY_KEY_IDENTIFIER;
	}
	else if (id == QSC_OID_ID_EXTENDED_KEY_USAGE)
	{
		type = QSC_X509_EXTENSION_EXTENDED_KEY_USAGE;
	}
	else if (id == QSC_OID_ID_AUTHORITY_INFO_ACCESS)
	{
		type = QSC_X509_EXTENSION_AUTHORITY_INFO_ACCESS;
	}
	else if (id == QSC_OID_ID_SUBJECT_INFO_ACCESS)
	{
		type = QSC_X509_EXTENSION_SUBJECT_INFO_ACCESS;
	}
	else if (id == QSC_OID_ID_CRL_NUMBER)
	{
		type = QSC_X509_EXTENSION_CRL_NUMBER;
	}

	return type;
}

static qsc_asn1_status x509_copy_unsigned_integer(const qsc_encoding_ber_element* element, uint8_t* output, size_t otplen, size_t* outlen)
{
	qsc_asn1_status status;
	size_t ofs;
	size_t ilen;
	size_t i;
	bool nonzero;

	status = QSC_ASN1_STATUS_FAILURE;
	ofs = 0U;
	ilen = 0U;
	nonzero = false;

	if (element == (const qsc_encoding_ber_element*)NULL || output == (uint8_t*)NULL || outlen == (size_t*)NULL)
	{
		status = QSC_ASN1_STATUS_INVALID_INPUT;
	}
	else
	{
		status = qsc_asn1_require_tag(element, QSC_ASN1_CLASS_UNIVERSAL, false, QSC_ASN1_TAG_INTEGER);

		if (status == QSC_ASN1_STATUS_SUCCESS)
		{
			if (element->length == 0U || element->value == (const uint8_t*)NULL)
			{
				status = QSC_ASN1_STATUS_INVALID_LENGTH;
			}
			else if ((element->value[0U] & 0x80U) != 0U)
			{
				/* CertificateSerialNumber must be non-negative. */
				status = QSC_ASN1_STATUS_INVALID_ENCODING;
			}
			else
			{
				/* DER INTEGER must be minimally encoded.
				 * A leading 0x00 is permitted only when needed to keep the value positive. */
				if (element->length > 1U && element->value[0U] == 0x00U)
				{
					if ((element->value[1U] & 0x80U) == 0U)
					{
						status = QSC_ASN1_STATUS_INVALID_ENCODING;
					}
					else
					{
						ofs = 1U;
					}
				}

				if (status == QSC_ASN1_STATUS_SUCCESS)
				{
					ilen = element->length - ofs;

					if (ilen == 0U)
					{
						status = QSC_ASN1_STATUS_INVALID_LENGTH;
					}
					else if (ilen > otplen)
					{
						status = QSC_ASN1_STATUS_BUFFER_TOO_SMALL;
					}
					else
					{
						for (i = ofs; i < element->length; ++i)
						{
							if (element->value[i] != 0U)
							{
								nonzero = true;
								break;
							}
						}

						if (nonzero == false)
						{
							status = QSC_ASN1_STATUS_INVALID_ENCODING;
						}
						else
						{
							qsc_memutils_clear(output, otplen);
							qsc_memutils_copy(output, element->value + ofs, ilen);
							*outlen = ilen;
							status = QSC_ASN1_STATUS_SUCCESS;
						}
					}
				}
			}
		}
	}

	return status;
}

static uint16_t x509_map_key_usage_bits(const uint8_t* data, size_t datalen, uint8_t unused)
{
	uint16_t masktab[9U] =
	{
		QSC_X509_KEY_USAGE_DIGITAL_SIGNATURE,
		QSC_X509_KEY_USAGE_NON_REPUDIATION,
		QSC_X509_KEY_USAGE_KEY_ENCIPHERMENT,
		QSC_X509_KEY_USAGE_DATA_ENCIPHERMENT,
		QSC_X509_KEY_USAGE_KEY_AGREEMENT,
		QSC_X509_KEY_USAGE_KEY_CERT_SIGN,
		QSC_X509_KEY_USAGE_CRL_SIGN,
		QSC_X509_KEY_USAGE_ENCIPHER_ONLY,
		QSC_X509_KEY_USAGE_DECIPHER_ONLY
	};

	size_t bytepos;
	size_t lastbyte;
	uint16_t bits;
	uint8_t bitmask;
	uint8_t effectivemask;

	bits = 0U;

	if (data != (const uint8_t*)NULL && datalen > 0U)
	{
		for (size_t bit = 0U; bit < 9U; ++bit)
		{
			bytepos = bit / 8U;
			bitmask = (uint8_t)(0x80U >> (bit % 8U));

			lastbyte = (datalen > 0U) ? datalen - 1U : 0U;
			effectivemask = (bytepos == lastbyte && unused > 0U)
				? (uint8_t)(bitmask & (uint8_t)(0xFFU << unused))
				: bitmask;

			if (bytepos < datalen && (data[bytepos] & effectivemask) != 0U)
			{
				bits |= masktab[bit];
			}
		}
	}

	return bits;
}

static uint32_t x509_map_eku_bits(qsc_oid_id id)
{
	uint32_t bits;

	bits = QSC_X509_EXTENDED_KEY_USAGE_NONE;

	if (id == QSC_OID_ID_ANY_EXTENDED_KEY_USAGE)
	{
		bits = QSC_X509_EXTENDED_KEY_USAGE_ANY;
	}
	else if (id == QSC_OID_ID_SERVER_AUTH)
	{
		bits = QSC_X509_EXTENDED_KEY_USAGE_SERVER_AUTH;
	}
	else if (id == QSC_OID_ID_CLIENT_AUTH)
	{
		bits = QSC_X509_EXTENDED_KEY_USAGE_CLIENT_AUTH;
	}
	else if (id == QSC_OID_ID_CODE_SIGNING)
	{
		bits = QSC_X509_EXTENDED_KEY_USAGE_CODE_SIGNING;
	}
	else if (id == QSC_OID_ID_EMAIL_PROTECTION)
	{
		bits = QSC_X509_EXTENDED_KEY_USAGE_EMAIL_PROTECTION;
	}
	else if (id == QSC_OID_ID_TIME_STAMPING)
	{
		bits = QSC_X509_EXTENDED_KEY_USAGE_TIME_STAMPING;
	}
	else if (id == QSC_OID_ID_OCSP_SIGNING)
	{
		bits = QSC_X509_EXTENDED_KEY_USAGE_OCSP_SIGNING;
	}

	return bits;
}

static qsc_asn1_status x509_decode_raw_extension(const qsc_encoding_ber_element* element, qsc_x509_extension* extension)
{
	const qsc_encoding_ber_element* child;
	size_t index;
	qsc_asn1_status status;
	qsc_oid_id oidid;

	status = QSC_ASN1_STATUS_FAILURE;
	child = (const qsc_encoding_ber_element*)NULL;
	index = 0U;
	oidid = QSC_OID_ID_NONE;

	if (element == (const qsc_encoding_ber_element*)NULL || extension == (qsc_x509_extension*)NULL)
	{
		status = QSC_ASN1_STATUS_INVALID_INPUT;
	}
	else
	{
		qsc_memutils_clear((uint8_t*)extension, sizeof(qsc_x509_extension));
		status = x509_require_sequence(element);

		if (status == QSC_ASN1_STATUS_SUCCESS)
		{
			if (qsc_asn1_child_count(element) < 2U || qsc_asn1_child_count(element) > 3U)
			{
				status = QSC_ASN1_STATUS_INVALID_LENGTH;
			}
			else
			{
				child = qsc_asn1_child_at(element, 0U);

				if (child == (const qsc_encoding_ber_element*)NULL)
				{
					status = QSC_ASN1_STATUS_NOT_FOUND;
				}
				else
				{
					status = qsc_asn1_decode_oid(child, &extension->extension_oid);

					if (status == QSC_ASN1_STATUS_SUCCESS)
					{
						oidid = qsc_oid_identify(&extension->extension_oid);
						extension->oid = oidid;
						extension->type = x509_extension_type_from_oid(oidid);
						index = 1U;
						child = qsc_asn1_child_at(element, index);

						if (child != (const qsc_encoding_ber_element*)NULL &&
							qsc_asn1_element_is_tag(child, QSC_ASN1_CLASS_UNIVERSAL, false, QSC_ASN1_TAG_BOOLEAN) == true)
						{
							status = qsc_asn1_decode_boolean(child, &extension->critical);
							index = 2U;
						}
						else
						{
							extension->critical = false;
						}

						if (status == QSC_ASN1_STATUS_SUCCESS)
						{
							child = qsc_asn1_child_at(element, index);

							if (child == (const qsc_encoding_ber_element*)NULL)
							{
								status = QSC_ASN1_STATUS_NOT_FOUND;
							}
							else
							{
								status = qsc_asn1_decode_octet_string(child, extension->value, sizeof(extension->value), &extension->valuelen);
							}
						}
					}
				}
			}
		}
	}

	return status;
}

static qsc_asn1_status x509_parse_basic_constraints(const qsc_x509_extension* extension, qsc_x509_basic_constraints* constraints)
{
	qsc_encoding_ber_element* root;
	const qsc_encoding_ber_element* child;
	uint64_t value;
	size_t ci;
	size_t consumed;
	qsc_asn1_status status;

	root = (qsc_encoding_ber_element*)NULL;
	child = (const qsc_encoding_ber_element*)NULL;
	consumed = 0U;
	value = 0U;
	status = QSC_ASN1_STATUS_FAILURE;

	if (extension == (const qsc_x509_extension*)NULL || constraints == (qsc_x509_basic_constraints*)NULL)
	{
		status = QSC_ASN1_STATUS_INVALID_INPUT;
	}
	else
	{
		root = qsc_encoding_der_decode_element(extension->value, extension->valuelen, &consumed);

		if (root == (qsc_encoding_ber_element*)NULL)
		{
			status = QSC_ASN1_STATUS_INVALID_ENCODING;
		}
		else if (consumed != extension->valuelen)
		{
			status = QSC_ASN1_STATUS_INVALID_LENGTH;
		}
		else
		{
			status = x509_require_sequence(root);

			if (status == QSC_ASN1_STATUS_SUCCESS)
			{
				constraints->present = true;
				constraints->critical = extension->critical;
				constraints->ca = false;
				constraints->pathlen_present = false;
				constraints->pathlen = 0U;

				ci = 0U;

				child = qsc_asn1_child_at(root, ci);

				if (child != NULL && qsc_asn1_element_is_tag(child,
					QSC_ASN1_CLASS_UNIVERSAL, false, QSC_ASN1_TAG_BOOLEAN))
				{
					status = qsc_asn1_decode_boolean(child, &constraints->ca);
					ci = 1U;
				}

				if (status == QSC_ASN1_STATUS_SUCCESS)
				{
					child = qsc_asn1_child_at(root, ci);
					if (child != NULL)
					{
						status = qsc_asn1_decode_uint64(child, &value);
						if (status == QSC_ASN1_STATUS_SUCCESS)
						{
							constraints->pathlen_present = true;
							constraints->pathlen = (uint32_t)value;
						}
					}
				}
			}
		}

		if (root != (qsc_encoding_ber_element*)NULL)
		{
			qsc_encoding_ber_free_element(root);
		}
	}

	return status;
}

static qsc_asn1_status x509_parse_key_usage(const qsc_x509_extension* extension, qsc_x509_key_usage* usage)
{
	qsc_encoding_ber_element* root;
	qsc_asn1_bit_string bitstr = { 0 };
	size_t consumed;
	qsc_asn1_status status;

	root = (qsc_encoding_ber_element*)NULL;
	consumed = 0U;
	status = QSC_ASN1_STATUS_FAILURE;

	if (extension == (const qsc_x509_extension*)NULL || usage == (qsc_x509_key_usage*)NULL)
	{
		status = QSC_ASN1_STATUS_INVALID_INPUT;
	}
	else
	{
		root = qsc_encoding_der_decode_element(extension->value, extension->valuelen, &consumed);

		if (root == (qsc_encoding_ber_element*)NULL)
		{
			status = QSC_ASN1_STATUS_INVALID_ENCODING;
		}
		else if (consumed != extension->valuelen)
		{
			status = QSC_ASN1_STATUS_INVALID_LENGTH;
		}
		else
		{
			status = qsc_asn1_decode_bit_string(root, &bitstr);

			if (status == QSC_ASN1_STATUS_SUCCESS)
			{
				usage->present = true;
				usage->critical = extension->critical;
				usage->bits = x509_map_key_usage_bits(bitstr.data, bitstr.length, bitstr.unused);
			}
		}

		if (root != (qsc_encoding_ber_element*)NULL)
		{
			qsc_encoding_ber_free_element(root);
		}
	}

	return status;
}

static qsc_asn1_status x509_parse_extended_key_usage(const qsc_x509_extension* extension, qsc_x509_extended_key_usage* eku)
{
	qsc_encoding_ber_element* root;
	const qsc_encoding_ber_element* child;
	qsc_asn1_oid oid = { 0 };
	qsc_oid_id id;
	size_t consumed;
	qsc_asn1_status status;

	root = (qsc_encoding_ber_element*)NULL;
	child = (const qsc_encoding_ber_element*)NULL;
	id = QSC_OID_ID_NONE;
	consumed = 0U;
	status = QSC_ASN1_STATUS_FAILURE;

	if (extension == (const qsc_x509_extension*)NULL || eku == (qsc_x509_extended_key_usage*)NULL)
	{
		status = QSC_ASN1_STATUS_INVALID_INPUT;
	}
	else
	{
		root = qsc_encoding_der_decode_element(extension->value, extension->valuelen, &consumed);

		if (root == (qsc_encoding_ber_element*)NULL)
		{
			status = QSC_ASN1_STATUS_INVALID_ENCODING;
		}
		else if (consumed != extension->valuelen)
		{
			status = QSC_ASN1_STATUS_INVALID_LENGTH;
		}
		else
		{
			status = x509_require_sequence(root);

			if (status == QSC_ASN1_STATUS_SUCCESS)
			{
				eku->present = true;
				eku->critical = extension->critical;
				eku->bits = QSC_X509_EXTENDED_KEY_USAGE_NONE;

				for (size_t i = 0U; i < qsc_asn1_child_count(root); ++i)
				{
					child = qsc_asn1_child_at(root, i);

					if (child == (const qsc_encoding_ber_element*)NULL)
					{
						status = QSC_ASN1_STATUS_NOT_FOUND;
						break;
					}

					status = qsc_asn1_decode_oid(child, &oid);

					if (status != QSC_ASN1_STATUS_SUCCESS)
					{
						break;
					}

					id = qsc_oid_identify(&oid);
					eku->bits |= x509_map_eku_bits(id);
				}
			}
		}

		if (root != (qsc_encoding_ber_element*)NULL)
		{
			qsc_encoding_ber_free_element(root);
		}
	}

	return status;
}

static qsc_asn1_status x509_parse_subject_key_identifier(const qsc_x509_extension* extension, qsc_x509_subject_key_identifier* ski)
{
	qsc_encoding_ber_element* root;
	size_t consumed;
	qsc_asn1_status status;

	root = (qsc_encoding_ber_element*)NULL;
	consumed = 0U;
	status = QSC_ASN1_STATUS_FAILURE;

	if (extension == (const qsc_x509_extension*)NULL || ski == (qsc_x509_subject_key_identifier*)NULL)
	{
		status = QSC_ASN1_STATUS_INVALID_INPUT;
	}
	else
	{
		root = qsc_encoding_der_decode_element(extension->value, extension->valuelen, &consumed);

		if (root == (qsc_encoding_ber_element*)NULL)
		{
			status = QSC_ASN1_STATUS_INVALID_ENCODING;
		}
		else if (consumed != extension->valuelen)
		{
			status = QSC_ASN1_STATUS_INVALID_LENGTH;
		}
		else
		{
			status = qsc_asn1_decode_octet_string(root, ski->identifier, sizeof(ski->identifier), &ski->identifierlen);

			if (status == QSC_ASN1_STATUS_SUCCESS)
			{
				ski->present = true;
				ski->critical = extension->critical;
			}
		}

		if (root != (qsc_encoding_ber_element*)NULL)
		{
			qsc_encoding_ber_free_element(root);
		}
	}

	return status;
}

static qsc_asn1_status x509_parse_authority_cert_issuer(const qsc_encoding_ber_element* element, qsc_x509_authority_key_identifier* aki)
{
	const qsc_encoding_ber_element* child;
	const qsc_encoding_ber_element* inner;
	qsc_asn1_status status;

	child = (const qsc_encoding_ber_element*)NULL;
	inner = (const qsc_encoding_ber_element*)NULL;
	status = QSC_ASN1_STATUS_FAILURE;

	if (element == (const qsc_encoding_ber_element*)NULL || aki == (qsc_x509_authority_key_identifier*)NULL)
	{
		status = QSC_ASN1_STATUS_INVALID_INPUT;
	}
	else if (qsc_asn1_element_is_tag(element, QSC_ASN1_CLASS_CONTEXT, true, 1U) == false)
	{
		status = QSC_ASN1_STATUS_INVALID_TAG;
	}
	else
	{
		aki->issuer_present = true;
		status = QSC_ASN1_STATUS_SUCCESS;

		for (size_t i = 0U; i < qsc_asn1_child_count(element); ++i)
		{
			child = qsc_asn1_child_at(element, i);

			if (child == (const qsc_encoding_ber_element*)NULL)
			{
				status = QSC_ASN1_STATUS_NOT_FOUND;
				break;
			}

			if (qsc_asn1_element_is_tag(child, QSC_ASN1_CLASS_CONTEXT, true, 4U) == true)
			{
				if (aki->issuername_present == true)
				{
					status = QSC_ASN1_STATUS_INVALID_ENCODING;
					break;
				}

				status = qsc_asn1_get_explicit_child(child, &inner);

				if (status != QSC_ASN1_STATUS_SUCCESS)
				{
					break;
				}

				status = qsc_x509_name_parse(inner, &aki->issuername);

				if (status != QSC_ASN1_STATUS_SUCCESS)
				{
					break;
				}

				aki->issuername_present = true;
			}
		}
	}

	return status;
}

static qsc_asn1_status x509_parse_authority_key_identifier(const qsc_x509_extension* extension, qsc_x509_authority_key_identifier* aki)
{
	qsc_encoding_ber_element* root;
	const qsc_encoding_ber_element* child;
	size_t consumed;
	qsc_asn1_status status;

	root = (qsc_encoding_ber_element*)NULL;
	child = (const qsc_encoding_ber_element*)NULL;
	consumed = 0U;
	status = QSC_ASN1_STATUS_FAILURE;

	if (extension == (const qsc_x509_extension*)NULL || aki == (qsc_x509_authority_key_identifier*)NULL)
	{
		status = QSC_ASN1_STATUS_INVALID_INPUT;
	}
	else
	{
		qsc_memutils_clear((uint8_t*)aki, sizeof(qsc_x509_authority_key_identifier));

		root = qsc_encoding_der_decode_element(extension->value, extension->valuelen, &consumed);

		if (root == (qsc_encoding_ber_element*)NULL)
		{
			status = QSC_ASN1_STATUS_INVALID_ENCODING;
		}
		else if (consumed != extension->valuelen)
		{
			status = QSC_ASN1_STATUS_INVALID_LENGTH;
		}
		else
		{
			status = x509_require_sequence(root);

			if (status == QSC_ASN1_STATUS_SUCCESS)
			{
				aki->present = true;
				aki->critical = extension->critical;

				for (size_t i = 0U; i < qsc_asn1_child_count(root); ++i)
				{
					child = qsc_asn1_child_at(root, i);

					if (child == (const qsc_encoding_ber_element*)NULL)
					{
						status = QSC_ASN1_STATUS_NOT_FOUND;
						break;
					}

					if (qsc_asn1_element_is_tag(child, QSC_ASN1_CLASS_CONTEXT, false, 0U) == true)
					{
						if (aki->keyidentifierlen != 0U)
						{
							status = QSC_ASN1_STATUS_INVALID_ENCODING;
							break;
						}

						if (child->length > sizeof(aki->keyidentifier) || child->value == (const uint8_t*)NULL)
						{
							status = QSC_ASN1_STATUS_BUFFER_TOO_SMALL;
							break;
						}

						qsc_memutils_copy(aki->keyidentifier, child->value, child->length);
						aki->keyidentifierlen = child->length;
					}
					else if (qsc_asn1_element_is_tag(child, QSC_ASN1_CLASS_CONTEXT, true, 1U) == true)
					{
						if (aki->issuer_present == true)
						{
							status = QSC_ASN1_STATUS_INVALID_ENCODING;
							break;
						}

						status = x509_parse_authority_cert_issuer(child, aki);

						if (status != QSC_ASN1_STATUS_SUCCESS)
						{
							break;
						}
					}
					else if (qsc_asn1_element_is_tag(child, QSC_ASN1_CLASS_CONTEXT, false, 2U) == true)
					{
						if (aki->serial_present == true)
						{
							status = QSC_ASN1_STATUS_INVALID_ENCODING;
							break;
						}

						if (child->length > sizeof(aki->serial) || child->value == (const uint8_t*)NULL)
						{
							status = QSC_ASN1_STATUS_BUFFER_TOO_SMALL;
							break;
						}

						aki->serial_present = true;
						qsc_memutils_copy(aki->serial, child->value, child->length);
						aki->seriallen = child->length;
					}
					else
					{
						status = QSC_ASN1_STATUS_INVALID_TAG;
						break;
					}
				}
			}
		}

		if (root != (qsc_encoding_ber_element*)NULL)
		{
			qsc_encoding_ber_free_element(root);
		}
	}

	return status;
}

static qsc_asn1_status x509_parse_general_names(const qsc_x509_extension* extension, qsc_x509_general_name* entries, size_t* count, bool* present, bool* critical)
{
	qsc_encoding_ber_element* root;
	const qsc_encoding_ber_element* child;
	qsc_asn1_oid oid = { 0 };
	qsc_oid_id oidid;
	size_t consumed;
	size_t ecount;
	size_t i;
	size_t j;
	qsc_asn1_status status;
	bool valid;

	root = (qsc_encoding_ber_element*)NULL;
	child = (const qsc_encoding_ber_element*)NULL;
	oidid = QSC_OID_ID_NONE;
	consumed = 0U;
	ecount = 0U;
	status = QSC_ASN1_STATUS_FAILURE;

	if (extension == (const qsc_x509_extension*)NULL || entries == (qsc_x509_general_name*)NULL || count == (size_t*)NULL || present == (bool*)NULL || critical == (bool*)NULL)
	{
		status = QSC_ASN1_STATUS_INVALID_INPUT;
	}
	else
	{
		root = qsc_encoding_der_decode_element(extension->value, extension->valuelen, &consumed);

		if (root == (qsc_encoding_ber_element*)NULL)
		{
			status = QSC_ASN1_STATUS_INVALID_ENCODING;
		}
		else if (consumed != extension->valuelen)
		{
			status = QSC_ASN1_STATUS_INVALID_LENGTH;
		}
		else
		{
			status = x509_require_sequence(root);

			if (status == QSC_ASN1_STATUS_SUCCESS)
			{
				*present = true;
				*critical = extension->critical;
				*count = 0U;

				for (i = 0U; i < qsc_asn1_child_count(root) && ecount < QSC_X509_SAN_ENTRIES_MAX; ++i)
				{
					child = qsc_asn1_child_at(root, i);

					if (child == (const qsc_encoding_ber_element*)NULL)
					{
						status = QSC_ASN1_STATUS_NOT_FOUND;
						break;
					}

					qsc_memutils_clear((uint8_t*)&entries[ecount], sizeof(qsc_x509_general_name));

					if ((child->tagclass & 0xC0U) != QSC_ASN1_CLASS_CONTEXT)
					{
						continue;
					}

					entries[ecount].type = QSC_X509_GENERAL_NAME_NONE;

					if (child->tagnumber == 8U)
					{
						status = qsc_asn1_decode_oid(child, &oid);

						if (status == QSC_ASN1_STATUS_SUCCESS)
						{
							oidid = qsc_oid_identify(&oid);
							entries[ecount].type = QSC_X509_GENERAL_NAME_REGISTERED_ID;
							entries[ecount].oid = oidid;
							entries[ecount].registeredid = oid;
							entries[ecount].length = oid.length;
							++ecount;
						}
					}
					else if (child->tagnumber == 1U || child->tagnumber == 2U || child->tagnumber == 6U || child->tagnumber == 7U)
					{
						if (child->length <= QSC_X509_NAME_ATTRIBUTE_STRING_MAX && child->value != (const uint8_t*)NULL)
						{
							valid = true;

							if (child->tagnumber == 1U || child->tagnumber == 2U || child->tagnumber == 6U)
							{
								for (j = 0U; j < child->length; ++j)
								{
									if (child->value[j] == 0U || child->value[j] > 0x7FU)
									{
										valid = false;
										break;
									}
								}
							}

							if (valid == false)
							{
								status = QSC_ASN1_STATUS_INVALID_ENCODING;
								break;
							}

							entries[ecount].type = (child->tagnumber == 1U) ? QSC_X509_GENERAL_NAME_RFC822_NAME :
								(child->tagnumber == 2U) ? QSC_X509_GENERAL_NAME_DNS_NAME :
								(child->tagnumber == 6U) ? QSC_X509_GENERAL_NAME_UNIFORM_RESOURCE_IDENTIFIER :
								QSC_X509_GENERAL_NAME_IP_ADDRESS;

							qsc_memutils_copy(entries[ecount].data, child->value, child->length);
							entries[ecount].length = child->length;
							++ecount;
						}
					}
				}

				if (status == QSC_ASN1_STATUS_SUCCESS)
				{
					*count = ecount;
				}
			}
		}

		if (root != (qsc_encoding_ber_element*)NULL)
		{
			qsc_encoding_ber_free_element(root);
		}
	}

	return status;
}

static bool x509_extension_is_duplicate(const qsc_x509_extensions* extensions, const qsc_x509_extension* extension)
{
	bool res;

	res = false;

	if (extensions != (const qsc_x509_extensions*)NULL &&
		extension != (const qsc_x509_extension*)NULL)
	{
		for (size_t i = 0U; i < extensions->count; ++i)
		{
			const qsc_x509_extension* cur;

			cur = &extensions->entries[i];

			if (extension->type != QSC_X509_EXTENSION_UNKNOWN &&
				cur->type == extension->type)
			{
				res = true;
				break;
			}

			if (extension->type == QSC_X509_EXTENSION_UNKNOWN &&
				cur->type == QSC_X509_EXTENSION_UNKNOWN &&
				qsc_asn1_oid_compare(&cur->extension_oid, &extension->extension_oid) == true)
			{
				res = true;
				break;
			}
		}
	}

	return res;
}

static qsc_asn1_status x509_parse_extensions(const qsc_encoding_ber_element* element, qsc_x509_extensions* extensions)
{
	qsc_asn1_status status;
	qsc_x509_extension* ext;
	const qsc_encoding_ber_element* child;

	status = QSC_ASN1_STATUS_FAILURE;
	ext = (qsc_x509_extension*)NULL;
	child = (const qsc_encoding_ber_element*)NULL;

	if (element == (const qsc_encoding_ber_element*)NULL || extensions == (qsc_x509_extensions*)NULL)
	{
		status = QSC_ASN1_STATUS_INVALID_INPUT;
	}
	else
	{
		qsc_memutils_clear((uint8_t*)extensions, sizeof(qsc_x509_extensions));
		status = x509_require_sequence(element);

		if (status == QSC_ASN1_STATUS_SUCCESS)
		{
			for (size_t i = 0U; i < qsc_asn1_child_count(element) && extensions->count < QSC_X509_EXTENSIONS_MAX; ++i)
			{
				child = qsc_asn1_child_at(element, i);

				if (child == (const qsc_encoding_ber_element*)NULL)
				{
					status = QSC_ASN1_STATUS_NOT_FOUND;
					break;
				}

				ext = &extensions->entries[extensions->count];
				status = x509_decode_raw_extension(child, ext);

				if (status != QSC_ASN1_STATUS_SUCCESS)
				{
					break;
				}

				if (x509_extension_is_duplicate(extensions, ext) == true)
				{
					status = QSC_ASN1_STATUS_INVALID_ENCODING;
					break;
				}

				switch (ext->type)
				{
				case QSC_X509_EXTENSION_BASIC_CONSTRAINTS:
					status = x509_parse_basic_constraints(ext, &extensions->basicconstraints);
					break;
				case QSC_X509_EXTENSION_KEY_USAGE:
					status = x509_parse_key_usage(ext, &extensions->keyusage);
					break;
				case QSC_X509_EXTENSION_EXTENDED_KEY_USAGE:
					status = x509_parse_extended_key_usage(ext, &extensions->extendedkeyusage);
					break;
				case QSC_X509_EXTENSION_SUBJECT_KEY_IDENTIFIER:
					status = x509_parse_subject_key_identifier(ext, &extensions->subjectkeyidentifier);
					break;
				case QSC_X509_EXTENSION_AUTHORITY_KEY_IDENTIFIER:
					status = x509_parse_authority_key_identifier(ext, &extensions->authoritykeyidentifier);
					break;
				case QSC_X509_EXTENSION_SUBJECT_ALT_NAME:
					status = x509_parse_general_names(ext, extensions->subjectaltname.entries, &extensions->subjectaltname.count, &extensions->subjectaltname.present, &extensions->subjectaltname.critical);
					break;
				case QSC_X509_EXTENSION_ISSUER_ALT_NAME:
					status = x509_parse_general_names(ext, extensions->issueraltname.entries, &extensions->issueraltname.count, &extensions->issueraltname.present, &extensions->issueraltname.critical);
					break;
				default:
					status = QSC_ASN1_STATUS_SUCCESS;
				}

				if (status != QSC_ASN1_STATUS_SUCCESS)
				{
					break;
				}

				extensions->count += 1U;
			}

			if (status == QSC_ASN1_STATUS_SUCCESS && qsc_asn1_child_count(element) > QSC_X509_EXTENSIONS_MAX)
			{
				status = QSC_ASN1_STATUS_BUFFER_TOO_SMALL;
			}
		}
	}

	return status;
}

static qsc_asn1_status x509_validate_implicit_bit_string_content(const qsc_encoding_ber_element* element)
{
	uint8_t unusedbits;
	uint8_t lastoctet;
	qsc_asn1_status status;

	status = QSC_ASN1_STATUS_SUCCESS;
	unusedbits = 0U;
	lastoctet = 0U;

	if (element == (const qsc_encoding_ber_element*)NULL)
	{
		status = QSC_ASN1_STATUS_INVALID_INPUT;
	}
	else if (element->length == 0U || element->value == (const uint8_t*)NULL)
	{
		status = QSC_ASN1_STATUS_INVALID_ENCODING;
	}
	else
	{
		unusedbits = element->value[0];

		if (unusedbits > 7U)
		{
			status = QSC_ASN1_STATUS_INVALID_ENCODING;
		}
		else if (element->length == 1U)
		{
			if (unusedbits != 0U)
			{
				status = QSC_ASN1_STATUS_INVALID_ENCODING;
			}
		}
		else if (unusedbits != 0U)
		{
			lastoctet = element->value[element->length - 1U];

			if ((lastoctet & ((1U << unusedbits) - 1U)) != 0U)
			{
				status = QSC_ASN1_STATUS_INVALID_ENCODING;
			}
		}
	}

	return status;
}

static qsc_asn1_status x509_parse_tbs_certificate(const qsc_encoding_ber_element* tbs, qsc_x509_certificate* certificate)
{
	qsc_asn1_status status;
	const qsc_encoding_ber_element* child;
	const qsc_encoding_ber_element* inner;
	size_t index;
	uint64_t version;

	status = QSC_ASN1_STATUS_FAILURE;
	child = (const qsc_encoding_ber_element*)NULL;
	inner = (const qsc_encoding_ber_element*)NULL;
	index = 0U;
	version = 0U;

	if (tbs == (const qsc_encoding_ber_element*)NULL || certificate == (qsc_x509_certificate*)NULL)
	{
		status = QSC_ASN1_STATUS_INVALID_INPUT;
	}
	else
	{
		status = x509_require_sequence(tbs);

		if (status == QSC_ASN1_STATUS_SUCCESS)
		{
			certificate->version = 1U;
			child = qsc_asn1_child_at(tbs, 0U);

			if (status == QSC_ASN1_STATUS_SUCCESS &&
				child != (const qsc_encoding_ber_element*)NULL &&
				qsc_asn1_element_is_tag(child, QSC_ASN1_CLASS_CONTEXT, true, 0U) == true)
			{
				status = qsc_asn1_get_explicit_child(child, &inner);

				if (status == QSC_ASN1_STATUS_SUCCESS)
				{
					status = qsc_asn1_decode_uint64(inner, &version);

					if (status == QSC_ASN1_STATUS_SUCCESS)
					{
						if (version > 2U)
						{
							status = QSC_ASN1_STATUS_OUT_OF_RANGE;
						}
						else
						{
							certificate->version = (uint32_t)version + 1U;
							index = 1U;
						}
					}
				}
			}

			if (status == QSC_ASN1_STATUS_SUCCESS)
			{
				child = qsc_asn1_child_at(tbs, index + 0U);
				status = x509_copy_unsigned_integer(child, certificate->serialnumber, sizeof(certificate->serialnumber), &certificate->serialnumberlen);
			}

			if (status == QSC_ASN1_STATUS_SUCCESS)
			{
				child = qsc_asn1_child_at(tbs, index + 1U);
				status = qsc_x509_signature_algorithm_decode(child, &certificate->tbsignature);
			}

			if (status == QSC_ASN1_STATUS_SUCCESS)
			{
				child = qsc_asn1_child_at(tbs, index + 2U);
				status = qsc_x509_name_parse(child, &certificate->issuer);
			}

			if (status == QSC_ASN1_STATUS_SUCCESS)
			{
				child = qsc_asn1_child_at(tbs, index + 3U);
				status = qsc_x509_validity_decode(&certificate->validity, child);
			}

			if (status == QSC_ASN1_STATUS_SUCCESS)
			{
				child = qsc_asn1_child_at(tbs, index + 4U);
				status = qsc_x509_name_parse(child, &certificate->subject);
			}

			if (status == QSC_ASN1_STATUS_SUCCESS)
			{
				child = qsc_asn1_child_at(tbs, index + 5U);
				status = qsc_x509_subject_public_key_info_decode(child, &certificate->subjectpublickeyinfo);
			}

			{
				bool seenissueruid;
				bool seensubjectuid;
				bool seenextensions;

				seenissueruid = false;
				seensubjectuid = false;
				seenextensions = false;

				for (size_t i = index + 6U; status == QSC_ASN1_STATUS_SUCCESS && i < qsc_asn1_child_count(tbs); ++i)
				{
					child = qsc_asn1_child_at(tbs, i);

					if (child == (const qsc_encoding_ber_element*)NULL)
					{
						status = QSC_ASN1_STATUS_NOT_FOUND;
						break;
					}

					if (qsc_asn1_element_is_tag(child, QSC_ASN1_CLASS_CONTEXT, false, 1U) == true)
					{
						if (certificate->version < 2U || seenissueruid == true)
						{
							status = QSC_ASN1_STATUS_INVALID_ENCODING;
							break;
						}

						status = x509_validate_implicit_bit_string_content(child);

						if (status != QSC_ASN1_STATUS_SUCCESS)
						{
							break;
						}

						certificate->issueruniqueid_present = true;
						seenissueruid = true;
					}
					else if (qsc_asn1_element_is_tag(child, QSC_ASN1_CLASS_CONTEXT, false, 2U) == true)
					{
						if (certificate->version < 2U || seensubjectuid == true)
						{
							status = QSC_ASN1_STATUS_INVALID_ENCODING;
							break;
						}

						status = x509_validate_implicit_bit_string_content(child);

						if (status != QSC_ASN1_STATUS_SUCCESS)
						{
							break;
						}

						certificate->subjectuniqueid_present = true;
						seensubjectuid = true;
					}
					else if (qsc_asn1_element_is_tag(child, QSC_ASN1_CLASS_CONTEXT, true, 3U) == true)
					{
						if (certificate->version < 3U || seenextensions == true)
						{
							status = QSC_ASN1_STATUS_INVALID_ENCODING;
							break;
						}

						status = qsc_asn1_get_explicit_child(child, &inner);

						if (status == QSC_ASN1_STATUS_SUCCESS)
						{
							status = x509_parse_extensions(inner, &certificate->extensions);

							if (status == QSC_ASN1_STATUS_SUCCESS)
							{
								seenextensions = true;
							}
						}
					}
					else
					{
						status = QSC_ASN1_STATUS_INVALID_TAG;
						break;
					}
				}
			}
		}
	}

	return status;
}

void qsc_x509_certificate_clear(qsc_x509_certificate* certificate)
{
	QSC_ASSERT(certificate != NULL);

	if (certificate != (qsc_x509_certificate*)NULL)
	{
		x509_certificate_release_preserved_der(certificate);
		qsc_memutils_secure_erase((uint8_t*)certificate, sizeof(qsc_x509_certificate));
	}
}

void qsc_x509_certificate_free(qsc_x509_certificate* certificate)
{
	qsc_x509_certificate_clear(certificate);
}

/*! \brief Decode a disjoint or temporarily detached DER input.
 * \param der: Borrowed DER bytes, kept live by the public entry point.
 * \param derlen: Available bytes.
 * \param certificate: Initialized destination, exclusively accessed.
 * \return ASN.1 decoding status.
 */
static qsc_asn1_status x509_certificate_decode_der_input(const uint8_t* der, size_t derlen, qsc_x509_certificate* certificate)
{
	QSC_ASSERT(der != NULL);
	QSC_ASSERT(certificate != NULL);

	qsc_encoding_ber_element* root;
	const qsc_encoding_ber_element* child;
	const uint8_t* tbsraw;
	qsc_asn1_bit_string bitstr = { 0 };
	qsc_asn1_status status;

	root = (qsc_encoding_ber_element*)NULL;
	child = (const qsc_encoding_ber_element*)NULL;
	tbsraw = (const uint8_t*)NULL;
	status = QSC_ASN1_STATUS_FAILURE;

	if (der == (const uint8_t*)NULL || derlen == 0U || certificate == (qsc_x509_certificate*)NULL)
	{
		status = QSC_ASN1_STATUS_INVALID_INPUT;
	}
	else
	{
		qsc_x509_certificate_clear(certificate);
		certificate->der = der;
		certificate->derlen = derlen;

		status = qsc_asn1_der_decode_exact(der, derlen, &root);

		if (status == QSC_ASN1_STATUS_SUCCESS)
		{
			status = x509_get_validated_tbs_region(der, derlen, &tbsraw, &certificate->tbsdatalen);
		}

		if (status == QSC_ASN1_STATUS_SUCCESS)
		{
			status = x509_require_sequence(root);

			if (status == QSC_ASN1_STATUS_SUCCESS)
			{
				if (qsc_asn1_child_count(root) != 3U)
				{
					status = QSC_ASN1_STATUS_INVALID_LENGTH;
				}
			}

			if (status == QSC_ASN1_STATUS_SUCCESS)
			{
				child = qsc_asn1_child_at(root, 0U);

				if (child == (const qsc_encoding_ber_element*)NULL)
				{
					status = QSC_ASN1_STATUS_NOT_FOUND;
				}
				else
				{
					status = x509_parse_tbs_certificate(child, certificate);

					if (status == QSC_ASN1_STATUS_SUCCESS)
					{
						if (tbsraw == (const uint8_t*)NULL || certificate->tbsdatalen == 0U)
						{
							status = QSC_ASN1_STATUS_INVALID_ENCODING;
						}
						else
						{
							certificate->tbsdata = tbsraw;
						}
					}
				}
			}

			if (status == QSC_ASN1_STATUS_SUCCESS)
			{
				child = qsc_asn1_child_at(root, 1U);
				status = qsc_x509_signature_algorithm_decode(child, &certificate->signaturealgorithm);
			}

			if (status == QSC_ASN1_STATUS_SUCCESS)
			{
				if (qsc_x509_signature_algorithm_equal(&certificate->tbsignature, &certificate->signaturealgorithm) == false)
				{
					status = QSC_ASN1_STATUS_INVALID_ENCODING;
				}
			}

			if (status == QSC_ASN1_STATUS_SUCCESS)
			{
				child = qsc_asn1_child_at(root, 2U);
				status = qsc_asn1_decode_bit_string(child, &bitstr);

				if (status == QSC_ASN1_STATUS_SUCCESS)
				{
					if (bitstr.unused != 0U)
					{
						status = QSC_ASN1_STATUS_INVALID_ENCODING;
					}
					else if (bitstr.length > QSC_X509_SIGNATURE_MAX || bitstr.length >= derlen)
					{
						status = QSC_ASN1_STATUS_BUFFER_TOO_SMALL;
					}
					else
					{
						/* Strict DER and the three-child sequence place the signature at the end. */
						certificate->signature = der + (derlen - bitstr.length);
						certificate->signaturestorage = QSC_X509_STORAGE_CLASS_BORROWED;
						certificate->signaturelen = bitstr.length;
						certificate->signatureunusedbits = bitstr.unused;
					}
				}
			}
		}

		if (status != QSC_ASN1_STATUS_SUCCESS)
		{
			qsc_x509_certificate_clear(certificate);
		}

		if (root != (qsc_encoding_ber_element*)NULL)
		{
			qsc_encoding_ber_free_element(root);
		}
	}

	return status;
}

/*!
 * \brief Decodes a DER encoded X.509 certificate.
 * \param der: [const uint8_t*] The DER encoded certificate.
 * \param derlen: [size_t] The length of the DER certificate in octets.
 * \param certificate: [qsc_x509_certificate*] Receives the decoded certificate.
 * \return [qsc_asn1_status] Returns QSC_ASN1_STATUS_SUCCESS on success.
 */
qsc_asn1_status qsc_x509_certificate_decode_der(const uint8_t* der, size_t derlen, qsc_x509_certificate* certificate)
{
	const uint8_t* previous = NULL;
	qsc_asn1_status status;

	if (certificate == NULL || der == NULL || derlen == 0U)
	{
		return QSC_ASN1_STATUS_INVALID_INPUT;
	}

	if (certificate->der == der && certificate->derowned)
	{
		if (derlen != certificate->derlen)
		{
			return QSC_ASN1_STATUS_INVALID_LENGTH;
		}

		/* Keep the input alive while the decoder replaces the destination. */
		previous = certificate->der;
		certificate->der = NULL;
	}

	status = x509_certificate_decode_der_input(der, derlen, certificate);

	if (previous != NULL && status == QSC_ASN1_STATUS_SUCCESS)
	{
		certificate->derowned = true;
		previous = NULL;
	}

	if (previous != NULL)
	{
		qsc_memutils_alloc_free((void*)previous);
	}

	return status;
}

const qsc_x509_extension* qsc_x509_certificate_find_extension(const qsc_x509_certificate* certificate, qsc_x509_extension_type type)
{
	QSC_ASSERT(certificate != NULL);

	const qsc_x509_extension* extension;

	extension = (const qsc_x509_extension*)NULL;

	if (certificate != (const qsc_x509_certificate*)NULL)
	{
		for (size_t i = 0U; i < certificate->extensions.count; ++i)
		{
			if (certificate->extensions.entries[i].type == type)
			{
				extension = &certificate->extensions.entries[i];
				break;
			}
		}
	}

	return extension;
}

/*!
 * \brief Copy a certificate as a non-owning view and rebase its inline extension views.
 * \param destination: Empty destination slot, disjoint from source. Self-assignment is a no-op.
 * \param source: Live certificate. Keep its backing signature and DER immutable until all borrowers finish.
 */
void qsc_x509_certificate_copy_borrowed(qsc_x509_certificate* destination, const qsc_x509_certificate* source)
{
	if (destination != NULL && source != NULL && destination != source)
	{
		*destination = *source;
		destination->derowned = false;
		destination->signaturestorage = QSC_X509_STORAGE_CLASS_BORROWED;

		for (size_t i = 0U; i < destination->extensions.count && i < QSC_X509_EXTENSIONS_MAX; ++i)
		{
			qsc_x509_extension* ext = &destination->extensions.entries[i];

			if (ext->rawextnvalue.data == source->extensions.entries[i].value)
			{
				ext->rawextnvalue.data = ext->value;
			}
		}
	}
}

/* \endcond DOXYGEN_NO_DOCUMENT */

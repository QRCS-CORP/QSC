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

#include "x509rev.h"
#include "memutils.h"
#include "x509name.h"
#include "x509revext.h"

/* \cond DOXYGEN_NO_DOCUMENT */

static qsc_x509_revocation_status x509_map_crl_verify_status(qsc_x509_crl_verify_status status)
{
    qsc_x509_revocation_status res;

    switch (status)
    {
        case QSC_X509_CRL_VERIFY_STATUS_SUCCESS:
        {
            res = QSC_X509_REVOCATION_STATUS_GOOD;
            break;
        }
        case QSC_X509_CRL_VERIFY_STATUS_ISSUER_MISMATCH:
        {
            res = QSC_X509_REVOCATION_STATUS_ISSUER_MISMATCH;
            break;
        }
        case QSC_X509_CRL_VERIFY_STATUS_EXPIRED:
        case QSC_X509_CRL_VERIFY_STATUS_NOT_YET_VALID:
        {
            res = QSC_X509_REVOCATION_STATUS_CRL_EXPIRED;
            break;
        }
        case QSC_X509_CRL_VERIFY_STATUS_INVALID_INPUT:
        case QSC_X509_CRL_VERIFY_STATUS_INVALID_CRL:
        case QSC_X509_CRL_VERIFY_STATUS_ALGORITHM_MISMATCH:
        case QSC_X509_CRL_VERIFY_STATUS_KEY_USAGE_REJECTED:
        case QSC_X509_CRL_VERIFY_STATUS_SIGNATURE_REJECTED:
        case QSC_X509_CRL_VERIFY_STATUS_CALLBACK_FAILURE:
        case QSC_X509_CRL_VERIFY_STATUS_UNSUPPORTED:
        default:
        {
            res = QSC_X509_REVOCATION_STATUS_CRL_INVALID;
            break;
        }
    }

    return res;
}

static qsc_x509_revocation_status x509_check_crl_baseline(const qsc_x509_crl* crl, const qsc_x509_certificate* issuer, const qsc_x509_time* validationtime)
{
    qsc_x509_revocation_status res;

    res = QSC_X509_REVOCATION_STATUS_GOOD;

    if (crl == (const qsc_x509_crl*)NULL || issuer == (const qsc_x509_certificate*)NULL)
    {
        res = QSC_X509_REVOCATION_STATUS_ERROR;
    }
    else if (qsc_x509_crl_check_algorithms(crl) != QSC_X509_CRL_VERIFY_STATUS_SUCCESS)
    {
        res = QSC_X509_REVOCATION_STATUS_CRL_INVALID;
    }
    else if (qsc_x509_name_equals(&crl->issuer, &issuer->subject) == false)
    {
        res = QSC_X509_REVOCATION_STATUS_ISSUER_MISMATCH;
    }
    else if (issuer->extensions.keyusage.present == true && (issuer->extensions.keyusage.bits & QSC_X509_KEY_USAGE_CRL_SIGN) == 0U)
    {
        res = QSC_X509_REVOCATION_STATUS_CRL_INVALID;
    }
    else if (validationtime != (const qsc_x509_time*)NULL)
    {
        if (qsc_x509_time_compare(validationtime, &crl->thisupdate) < 0)
        {
            res = QSC_X509_REVOCATION_STATUS_CRL_EXPIRED;
        }
        else if (crl->nextupdate_present == true && qsc_x509_time_compare(validationtime, &crl->nextupdate) > 0)
        {
            res = QSC_X509_REVOCATION_STATUS_CRL_EXPIRED;
        }
    }

    return res;
}

void qsc_x509_revocation_options_initialize(qsc_x509_revocation_options* options)
{
    if (options != (qsc_x509_revocation_options*)NULL)
    {
        qsc_memutils_clear((uint8_t*)options, sizeof(qsc_x509_revocation_options));
        options->mode = QSC_X509_REVOCATION_MODE_NONE;
    }
}

qsc_x509_revocation_status qsc_x509_certificate_check_revocation_with_crl(const qsc_x509_certificate* certificate, const qsc_x509_certificate* issuer, 
    const qsc_x509_crl* crl, qsc_x509_crl_signature_verify_callback verifycallback, void* verifycontext, const qsc_x509_time* validationtime)
{
    qsc_x509_revocation_status revstatus;
    qsc_x509_crl_verify_status vstatus;

    revstatus = QSC_X509_REVOCATION_STATUS_ERROR;
    vstatus = QSC_X509_CRL_VERIFY_STATUS_INVALID_INPUT;

    if (certificate == NULL || issuer == NULL)
    {
        revstatus = QSC_X509_REVOCATION_STATUS_ERROR;
    }
    else if (crl == NULL)
    {
        revstatus = QSC_X509_REVOCATION_STATUS_CRL_NOT_FOUND;
    }
    else if (verifycallback == (qsc_x509_crl_signature_verify_callback)NULL)
    {
        revstatus = QSC_X509_REVOCATION_STATUS_CRL_INVALID;
    }
    else
    {
        revstatus = x509_check_crl_baseline(crl, issuer, validationtime);

        if (revstatus == QSC_X509_REVOCATION_STATUS_GOOD)
        {
            vstatus = qsc_x509_crl_check_certificate_scope(crl, certificate, issuer);
            revstatus = x509_map_crl_verify_status(vstatus);
        }

        if (revstatus == QSC_X509_REVOCATION_STATUS_GOOD)
        {
            vstatus = qsc_x509_crl_verify(crl, issuer, validationtime, verifycallback, verifycontext);
            revstatus = x509_map_crl_verify_status(vstatus);
        }

        if (revstatus == QSC_X509_REVOCATION_STATUS_GOOD)
        {
            if (qsc_x509_certificate_is_revoked_by_crl(certificate, crl) == true)
            {
                revstatus = QSC_X509_REVOCATION_STATUS_REVOKED;
            }
        }
    }

    return revstatus;
}

/*!
 * \brief Check certificate revocation status using resolver-driven CRL acquisition.
 * \param certificate: [const][struct] The certificate whose revocation status is being checked.
 * \param issuer: [const][struct] The issuer certificate for the target certificate.
 * \param options: [const][struct] The revocation policy and callback options.
 * \param validationtime: [const][struct] The time used to evaluate CRL validity.
 * \return [enum] Returns a qsc_x509_revocation_status code.
 */
qsc_x509_revocation_status qsc_x509_certificate_check_revocation(const qsc_x509_certificate* certificate, const qsc_x509_certificate* issuer,
	const qsc_x509_revocation_options* options, const qsc_x509_time* validationtime)
{
	qsc_x509_crl* basecrl;
	qsc_x509_crl* deltacrl;
	qsc_x509_crl* mergedcrl;
	qsc_asn1_status status;
	qsc_x509_crl_verify_status mstatus;
	qsc_x509_revocation_status revstatus;
	bool deltaavailable;

	basecrl = (qsc_x509_crl*)NULL;
	deltacrl = (qsc_x509_crl*)NULL;
	mergedcrl = (qsc_x509_crl*)NULL;
	deltaavailable = false;
	revstatus = QSC_X509_REVOCATION_STATUS_ERROR;
	status = QSC_ASN1_STATUS_FAILURE;
	mstatus = QSC_X509_CRL_VERIFY_STATUS_INVALID_INPUT;

	if (certificate == (const qsc_x509_certificate*)NULL || issuer == (const qsc_x509_certificate*)NULL)
	{
		revstatus = QSC_X509_REVOCATION_STATUS_ERROR;
	}
	else if (options == (const qsc_x509_revocation_options*)NULL || options->mode == QSC_X509_REVOCATION_MODE_NONE)
	{
		revstatus = QSC_X509_REVOCATION_STATUS_UNCHECKED;
	}
	else
	{
		basecrl = (qsc_x509_crl*)qsc_memutils_malloc(sizeof(qsc_x509_crl));

		if (basecrl == (qsc_x509_crl*)NULL)
		{
			revstatus = QSC_X509_REVOCATION_STATUS_ERROR;
		}
		else
		{
			qsc_memutils_clear((uint8_t*)basecrl, sizeof(qsc_x509_crl));

			if (options->deltaresolver != (qsc_x509_delta_crl_resolver_callback)NULL)
			{
				deltacrl = (qsc_x509_crl*)qsc_memutils_calloc(1U, sizeof(qsc_x509_crl));
				mergedcrl = (qsc_x509_crl*)qsc_memutils_calloc(1U, sizeof(qsc_x509_crl));

				if (deltacrl != (qsc_x509_crl*)NULL && mergedcrl != (qsc_x509_crl*)NULL)
				{
					status = options->deltaresolver(certificate, issuer, basecrl, deltacrl, &deltaavailable, options->deltaresolvercontext);

					if (status == QSC_ASN1_STATUS_SUCCESS)
					{
						if (deltaavailable == true)
						{
							mstatus = qsc_x509_apply_delta_crl(mergedcrl, basecrl, deltacrl, issuer, validationtime, options->verifycallback, options->verifycontext);

							if (mstatus == QSC_X509_CRL_VERIFY_STATUS_SUCCESS)
							{
								/* Both signed inputs passed verification and their issuing distribution points match. */
								mstatus = qsc_x509_crl_check_certificate_scope(basecrl, certificate, issuer);
								revstatus = x509_map_crl_verify_status(mstatus);

								if (revstatus == QSC_X509_REVOCATION_STATUS_GOOD && qsc_x509_crl_is_revoked(mergedcrl, certificate))
								{
									revstatus = QSC_X509_REVOCATION_STATUS_REVOKED;
								}
							}
							else
							{
								revstatus = x509_map_crl_verify_status(mstatus);
							}
						}
						else
						{
							revstatus = qsc_x509_certificate_check_revocation_with_crl(certificate, issuer, basecrl, options->verifycallback, options->verifycontext, validationtime);
						}
					}
				}
			}

			if (revstatus == QSC_X509_REVOCATION_STATUS_ERROR && options->resolver != (qsc_x509_crl_resolver_callback)NULL)
			{
				status = options->resolver(certificate, issuer, basecrl, options->resolvercontext);

				if (status != QSC_ASN1_STATUS_SUCCESS)
				{
					revstatus = QSC_X509_REVOCATION_STATUS_CRL_NOT_FOUND;
				}
				else
				{
					revstatus = qsc_x509_certificate_check_revocation_with_crl(certificate, issuer, basecrl, options->verifycallback, options->verifycontext, validationtime);
				}
			}
			else if (revstatus == QSC_X509_REVOCATION_STATUS_ERROR)
			{
				revstatus = QSC_X509_REVOCATION_STATUS_CRL_NOT_FOUND;
			}
		}
	}

	if (mergedcrl != (qsc_x509_crl*)NULL)
	{
		qsc_x509_crl_clear(mergedcrl);
		qsc_memutils_alloc_free(mergedcrl);
	}

	if (deltacrl != (qsc_x509_crl*)NULL)
	{
		qsc_x509_crl_clear(deltacrl);
		qsc_memutils_alloc_free(deltacrl);
	}

	if (basecrl != (qsc_x509_crl*)NULL)
	{
		qsc_x509_crl_clear(basecrl);
		qsc_memutils_alloc_free(basecrl);
	}

	return revstatus;
}

/* \endcond DOXYGEN_NO_DOCUMENT */

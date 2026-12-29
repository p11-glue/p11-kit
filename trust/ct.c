/*
 * Copyright (C) 2026 Red Hat Inc.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 *
 *     * Redistributions of source code must retain the above
 *       copyright notice, this list of conditions and the
 *       following disclaimer.
 *     * Redistributions in binary form must reproduce the
 *       above copyright notice, this list of conditions and
 *       the following disclaimer in the documentation and/or
 *       other materials provided with the distribution.
 *     * The names of contributors to this software may not be
 *       used to endorse or promote products derived from this
 *       software without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
 * "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
 * LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS
 * FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE
 * COPYRIGHT OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT,
 * INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING,
 * BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS
 * OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED
 * AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
 * OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF
 * THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH
 * DAMAGE.
 *
 * Author: Daiki Ueno
 */

#include "config.h"

#define P11_DEBUG_FLAG P11_DEBUG_TRUST

#include "ct.h"

#include "asn1.h"
#include "debug.h"
#include <string.h>

#define CT_TIMESTAMP_SIZE (32 + 8)

/* The shortest SCT still holding a version, a log id and a timestamp */
#define SCT_MIN_LEN (1 + CT_TIMESTAMP_SIZE)

static uint64_t
decode_uint64 (const uint8_t* data)
{
	uint64_t val = 0;

	for (size_t i = 0; i < 8; i++)
		val = (val << 8) | data[i];

	return val;
}

/*
 * Decode a CKA_X_CT_TIMESTAMPS value into the array of upki timestamps
 * expected by upki_check_revocation().  The returned array of count
 * items must be freed by the caller.
 */
upki_ct_timestamp *
p11_ct_decode_timestamps (const CK_ATTRIBUTE *attr,
			  size_t *count)
{
	const uint8_t *p = attr->pValue;
	upki_ct_timestamp *timestamps;

	return_val_if_fail (attr->ulValueLen % CT_TIMESTAMP_SIZE == 0, NULL);

	*count = attr->ulValueLen / CT_TIMESTAMP_SIZE;
	timestamps = reallocarray (NULL, *count, sizeof (*timestamps));
	return_val_if_fail (timestamps != NULL, NULL);

	for (size_t i = 0; i < *count; i++) {
		memcpy (timestamps[i].log_id, p, 32);
		p += 32;

		timestamps[i].timestamp_ms = decode_uint64 (p);
		p += 8;
	}

	return timestamps;
}

/*
 * Decode a signedCertificateTimestampList extension value into a
 * CKA_X_CT_TIMESTAMPS value: one 40-byte item per SCT, holding the log
 * id and the inclusion timestamp of the SCT, as the trust module
 * expects them (see common/pkcs11x.h).
 *
 * The extension value is an OCTET STRING wrapping a TLS-encoded list
 * of SCTs (RFC 6962 Section 3.3, kept by RFC 9162, whose Appendix A
 * defines SignedCertificateTimestampList ::= OCTET STRING):
 *
 *     opaque SerializedSCT<1..2^16-1>;
 *
 *     struct {
 *         SerializedSCT sct_list<1..2^16-1>;
 *     } SignedCertificateTimestampList;
 *
 * Each SerializedSCT holds the structure of RFC 6962 Section 3.2:
 * version(1) || log id(32) || timestamp(8, big-endian) || ...
 *
 * Returns false if the extension is malformed.  Otherwise the returned
 * buffer, to be freed by the caller, holds *out_len bytes; it is NULL
 * when the certificate carries no usable SCTs.
 */
bool
p11_ct_extract_sct_list (p11_dict *asn1_defs,
			 const unsigned char *ext,
			 size_t ext_len,
			 unsigned char **out,
			 size_t *out_len)
{
	unsigned char *items = NULL;
	unsigned char *list = NULL;
	asn1_node asn = NULL;
	size_t n_items = 0;
	size_t at, end, list_len, sct_len;
	bool ok = false;

	*out = NULL;
	*out_len = 0;

	/* The OCTET STRING wrapping the TLS-encoded list of SCTs */
	asn = p11_asn1_decode (asn1_defs, "PKIX1.SignedCertificateTimestampList",
	                       ext, ext_len, NULL);
	if (asn == NULL)
		return false;

	list = p11_asn1_read (asn, "", &list_len);
	if (list == NULL)
		goto cleanup;

	/* The list itself: a two-byte length, then the SCTs, each
	 * preceded by a two-byte length */
	if (list_len < 2 || (size_t)((list[0] << 8) | list[1]) != list_len - 2)
		goto cleanup;

	/* Every SCT contributes one fixed-size item */
	items = reallocarray (NULL, list_len / CT_TIMESTAMP_SIZE + 1,
			      CT_TIMESTAMP_SIZE);
	if (items == NULL)
		goto cleanup;

	at = 2;
	end = list_len;

	while (at < end) {
		/* Each SCT is preceded by a two-byte length */
		if (end - at < 2)
			goto cleanup;

		sct_len = ((size_t)list[at] << 8) | list[at + 1];
		at += 2;

		if (sct_len == 0 || end - at < sct_len)
			goto cleanup;

		/* Only v1 SCTs long enough to hold the log id and the
		 * timestamp have the expected layout; others cannot be
		 * used for the revocation check */
		if (sct_len >= SCT_MIN_LEN && list[at] == 0) {
			memcpy (items + (n_items * CT_TIMESTAMP_SIZE),
			        list + at + 1,
			        CT_TIMESTAMP_SIZE);
			n_items++;

		} else {
			p11_debug ("skipping an SCT that is not version 1 or is too short");
		}

		at += sct_len;
	}

	/* An empty value is represented by no buffer at all */
	if (n_items > 0) {
		*out = items;
		items = NULL;
		*out_len = n_items * CT_TIMESTAMP_SIZE;
	}

	ok = true;

cleanup:
	p11_asn1_free (asn);
	free (items);
	free (list);
	return ok;
}

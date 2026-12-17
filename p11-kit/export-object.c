/*
 * Copyright (c) 2023, Red Hat Inc.
 *
 * All rights reserved.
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
 * Author: Zoltan Fridrich <zfridric@redhat.com>, Daiki Ueno <dueno@redhat.com>
 */

#include "config.h"

#include "attrs.h"
#include "buffer.h"
#include "constants.h"
#define P11_DEBUG_FLAG P11_DEBUG_TOOL
#include "debug.h"
#include "iter.h"
#include "message.h"
#include "pem.h"
#include "options.h"
#include "tool.h"

#ifdef WITH_ASN1
#include "asn1.h"
#include "oid.h"
#endif

#include <assert.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef ENABLE_NLS
#include <libintl.h>
#define _(x) dgettext(PACKAGE_NAME, x)
#else
#define _(x) (x)
#endif

int
p11_kit_export_object (int argc,
		       char *argv[]);

#ifdef WITH_ASN1

typedef struct {
	p11_dict *defs;
	P11KitIter *iter;
} ExportData;

static void
export_data_uninit (ExportData *data)
{
	p11_dict_free (data->defs);
}

static void
prepend_leading_zero (CK_ATTRIBUTE *attr)
{
	if (*((unsigned char *)attr->pValue) & 0x80) {
		unsigned char *padded;

		return_if_fail (attr->ulValueLen < ULONG_MAX);
		padded = malloc (attr->ulValueLen + 1);
		return_if_fail (padded);
		memcpy (padded + 1, attr->pValue, attr->ulValueLen);
		*padded = 0x00;
		free (attr->pValue);
		attr->pValue = padded;
		attr->ulValueLen++;
	}
}

static unsigned char *
encode_pubkey_rsa (const ExportData *data,
		   CK_ATTRIBUTE *attrs,
		   size_t *len)
{
	asn1_node asn = NULL;
	CK_ATTRIBUTE *modulus, *public_exponent;
	unsigned char *der = NULL;
	int result;

	modulus = p11_attrs_find_valid (attrs, CKA_MODULUS);
	public_exponent = p11_attrs_find_valid (attrs, CKA_PUBLIC_EXPONENT);

	if (!modulus || !public_exponent) {
		p11_message (_("failed to retrieve attributes"));
		goto cleanup;
	}

	asn = p11_asn1_create (data->defs, "PKIX1.RSAPublicKey");
	if (!asn) {
		p11_debug ("unable to create RSAPublicKey");
		return NULL;
	}

	prepend_leading_zero (modulus);
	result = asn1_write_value (asn, "modulus", modulus->pValue, modulus->ulValueLen);
	if (result != ASN1_SUCCESS) {
		p11_debug ("unable to write modulus");
		goto cleanup;
	}

	prepend_leading_zero (public_exponent);
	result = asn1_write_value (asn, "publicExponent", public_exponent->pValue, public_exponent->ulValueLen);
	if (result != ASN1_SUCCESS) {
		p11_debug ("unable to write publicExponent");
		goto cleanup;
	}

	der = p11_asn1_encode (asn, len);
	if (!der) {
		p11_message ("unable to encode RSAPublicKey");
		goto cleanup;
	}

 cleanup:
	p11_asn1_free (asn);
	return der;
}

static unsigned char *
export_pubkey_rsa (const ExportData *data,
		   size_t *len)
{
	CK_ATTRIBUTE template[] = {
		{ CKA_MODULUS, },
		{ CKA_PUBLIC_EXPONENT, },
		{ CKA_INVALID },
	};
	CK_ATTRIBUTE *attrs = NULL;
	asn1_node asn = NULL;
	int result;
	unsigned char *spk = NULL, *der = NULL;
	const unsigned char null[] = { 0x05, 0x00 };
	size_t n_spk;

	attrs = p11_attrs_buildn (NULL, template, p11_attrs_count (template));
	if (!attrs) {
		p11_debug ("unable to build attributes");
		return NULL;
	}

	if (p11_kit_iter_load_attributes (data->iter,
					  attrs,
					  p11_attrs_count (attrs)) != CKR_OK) {
		p11_message (_("failed to retrieve attributes"));
		goto cleanup;
	}

	asn = p11_asn1_create (data->defs, "PKIX1.SubjectPublicKeyInfo");
	if (!asn) {
		p11_debug ("unable to create SubjectPublicKeyInfo");
		goto cleanup;
	}

	result = asn1_write_value (asn, "algorithm.algorithm",
				   P11_OID_PKIX1_RSA_STR, 1);
	if (result != ASN1_SUCCESS) {
		p11_debug ("unable to write algorithm OID");
		goto cleanup;
	}

	result = asn1_write_value (asn, "algorithm.parameters",
				   null, sizeof (null));
	if (result != ASN1_SUCCESS) {
		p11_debug ("unable to write algorithm parameters");
		goto cleanup;
	}

	spk = encode_pubkey_rsa (data, attrs, &n_spk);
	if (!spk) {
		p11_debug ("unable to encode RSA public key");
		goto cleanup;
	}

	result = asn1_write_value (asn, "subjectPublicKey", spk, n_spk * 8);
	if (result != ASN1_SUCCESS) {
		p11_debug ("unable to write subjectPublicKey for RSA");
		goto cleanup;
	}

	der = p11_asn1_encode (asn, len);

cleanup:
	free (spk);
	p11_asn1_free (asn);
	p11_attrs_free (attrs);
	return der;
}

static unsigned char *
export_pubkey_ec (const ExportData *data,
		  size_t *len)
{
	CK_ATTRIBUTE template[] = {
		{ CKA_EC_PARAMS, },
		{ CKA_EC_POINT, },
		{ CKA_INVALID },
	};
	CK_ATTRIBUTE *attrs = NULL;
	const CK_ATTRIBUTE *ec_params, *ec_point;
	asn1_node asn = NULL;
	int result;
	unsigned char *der = NULL;

	attrs = p11_attrs_buildn (NULL, template, p11_attrs_count (template));
	return_val_if_fail (attrs, NULL);

	if (p11_kit_iter_load_attributes (data->iter,
					  attrs,
					  p11_attrs_count (attrs)) != CKR_OK) {
		p11_message (_("failed to retrieve attributes"));
		goto cleanup;
	}

	ec_params = p11_attrs_find_valid (attrs, CKA_EC_PARAMS);
	ec_point = p11_attrs_find_valid (attrs, CKA_EC_POINT);

	if (!ec_params || !ec_point) {
		p11_message (_("failed to retrieve attributes"));
		goto cleanup;
	}

	asn = p11_asn1_create (data->defs, "PKIX1.SubjectPublicKeyInfo");
	if (!asn) {
		p11_debug ("unable to create SubjectPublicKeyInfo");
		goto cleanup;
	}

	result = asn1_write_value (asn, "algorithm.algorithm",
				   P11_OID_PKIX1_EC_STR, 1);
	if (result != ASN1_SUCCESS) {
		p11_debug ("unable to write algorithm OID");
		goto cleanup;
	}

	result = asn1_write_value (asn, "algorithm.parameters",
				   ec_params->pValue, ec_params->ulValueLen);
	if (result != ASN1_SUCCESS) {
		p11_debug ("unable to write algorithm parameters");
		goto cleanup;
	}

	/* Strip the leading 2 octets (DER header) for OCTET STRING */
	if (ec_point->ulValueLen < 2) {
		p11_message (_("corrupted value in attributes"));
		goto cleanup;
	}

	result = asn1_write_value (asn, "subjectPublicKey",
				   ((unsigned char *)ec_point->pValue) + 2,
				   (ec_point->ulValueLen - 2) * 8);
	if (result != ASN1_SUCCESS) {
		p11_debug ("unable to write value");
		goto cleanup;
	}

	der = p11_asn1_encode (asn, len);

cleanup:
	p11_asn1_free (asn);
	p11_attrs_free (attrs);
	return der;
}

typedef struct {
	CK_KEY_TYPE key_type;
	CK_ULONG parameter_set;
	const char *oid;
} PqcExportEntry;

/* Keep in sync with pqc_oid_map in import-object.c */
static const PqcExportEntry pqc_export_map[] = {
	/* ML-DSA */
	{ CKK_ML_DSA, CKP_ML_DSA_44, P11_OID_ML_DSA_44_STR },
	{ CKK_ML_DSA, CKP_ML_DSA_65, P11_OID_ML_DSA_65_STR },
	{ CKK_ML_DSA, CKP_ML_DSA_87, P11_OID_ML_DSA_87_STR },
	/* ML-KEM */
	{ CKK_ML_KEM, CKP_ML_KEM_512, P11_OID_ML_KEM_512_STR },
	{ CKK_ML_KEM, CKP_ML_KEM_768, P11_OID_ML_KEM_768_STR },
	{ CKK_ML_KEM, CKP_ML_KEM_1024, P11_OID_ML_KEM_1024_STR },
	/* SLH-DSA */
	{ CKK_SLH_DSA, CKP_SLH_DSA_SHA2_128S, P11_OID_SLH_DSA_SHA2_128S_STR },
	{ CKK_SLH_DSA, CKP_SLH_DSA_SHA2_128F, P11_OID_SLH_DSA_SHA2_128F_STR },
	{ CKK_SLH_DSA, CKP_SLH_DSA_SHA2_192S, P11_OID_SLH_DSA_SHA2_192S_STR },
	{ CKK_SLH_DSA, CKP_SLH_DSA_SHA2_192F, P11_OID_SLH_DSA_SHA2_192F_STR },
	{ CKK_SLH_DSA, CKP_SLH_DSA_SHA2_256S, P11_OID_SLH_DSA_SHA2_256S_STR },
	{ CKK_SLH_DSA, CKP_SLH_DSA_SHA2_256F, P11_OID_SLH_DSA_SHA2_256F_STR },
	{ CKK_SLH_DSA, CKP_SLH_DSA_SHAKE_128S, P11_OID_SLH_DSA_SHAKE_128S_STR },
	{ CKK_SLH_DSA, CKP_SLH_DSA_SHAKE_128F, P11_OID_SLH_DSA_SHAKE_128F_STR },
	{ CKK_SLH_DSA, CKP_SLH_DSA_SHAKE_192S, P11_OID_SLH_DSA_SHAKE_192S_STR },
	{ CKK_SLH_DSA, CKP_SLH_DSA_SHAKE_192F, P11_OID_SLH_DSA_SHAKE_192F_STR },
	{ CKK_SLH_DSA, CKP_SLH_DSA_SHAKE_256S, P11_OID_SLH_DSA_SHAKE_256S_STR },
	{ CKK_SLH_DSA, CKP_SLH_DSA_SHAKE_256F, P11_OID_SLH_DSA_SHAKE_256F_STR },
	{ 0, 0, NULL }
};

static const char *
find_pqc_export_oid (CK_KEY_TYPE key_type,
		     CK_ULONG parameter_set)
{
	const PqcExportEntry *entry;

	for (entry = pqc_export_map; entry->oid != NULL; entry++) {
		if (entry->key_type == key_type &&
		    entry->parameter_set == parameter_set)
			return entry->oid;
	}

	return NULL;
}

static unsigned char *
export_pubkey_pqc (const ExportData *data,
		   CK_KEY_TYPE key_type,
		   size_t *len)
{
	CK_ATTRIBUTE template[] = {
		{ CKA_VALUE, },
		{ CKA_PARAMETER_SET, },
		{ CKA_INVALID },
	};
	CK_ATTRIBUTE *attrs = NULL;
	const CK_ATTRIBUTE *value;
	CK_ULONG parameter_set;
	const char *oid;
	asn1_node asn = NULL;
	int result;
	unsigned char *der = NULL;

	attrs = p11_attrs_buildn (NULL, template, p11_attrs_count (template));
	return_val_if_fail (attrs, NULL);

	if (p11_kit_iter_load_attributes (data->iter,
					  attrs,
					  p11_attrs_count (attrs)) != CKR_OK) {
		p11_message (_("failed to retrieve attributes"));
		goto cleanup;
	}

	value = p11_attrs_find_valid (attrs, CKA_VALUE);
	if (!value) {
		p11_message (_("failed to retrieve public key value"));
		goto cleanup;
	}

	if (!p11_attrs_find_ulong (attrs, CKA_PARAMETER_SET, &parameter_set)) {
		p11_message (_("failed to retrieve parameter set"));
		goto cleanup;
	}

	oid = find_pqc_export_oid (key_type, parameter_set);
	if (!oid) {
		p11_message (_("unknown PQC key type/parameter set combination"));
		goto cleanup;
	}

	asn = p11_asn1_create (data->defs, "PKIX1.SubjectPublicKeyInfo");
	if (!asn) {
		p11_debug ("unable to create SubjectPublicKeyInfo");
		goto cleanup;
	}

	result = asn1_write_value (asn, "algorithm.algorithm", oid, 1);
	if (result != ASN1_SUCCESS) {
		p11_debug ("unable to write algorithm OID");
		goto cleanup;
	}

	/* PQC algorithms have absent parameters in AlgorithmIdentifier */
	result = asn1_write_value (asn, "algorithm.parameters", NULL, 0);
	if (result != ASN1_SUCCESS) {
		p11_debug ("unable to write algorithm parameters");
		goto cleanup;
	}

	result = asn1_write_value (asn, "subjectPublicKey",
				   value->pValue, value->ulValueLen * 8);
	if (result != ASN1_SUCCESS) {
		p11_debug ("unable to write subjectPublicKey");
		goto cleanup;
	}

	der = p11_asn1_encode (asn, len);

cleanup:
	p11_asn1_free (asn);
	p11_attrs_free (attrs);
	return der;
}

static unsigned char *
export_pubkey_asn1 (P11KitIter *iter,
		    CK_KEY_TYPE type,
		    size_t *len)
{
	ExportData data;
	unsigned char *der = NULL;

	data.defs = p11_asn1_defs_load ();
	if (!data.defs)
		goto cleanup;
	data.iter = iter;

	switch (type) {
	case CKK_RSA:
		der = export_pubkey_rsa (&data, len);
		break;
	case CKK_EC:
		der = export_pubkey_ec (&data, len);
		break;
	case CKK_ML_DSA:
	case CKK_ML_KEM:
	case CKK_SLH_DSA:
		der = export_pubkey_pqc (&data, type, len);
		break;
	default:
		p11_message (_("unsupported key type: %lu"), type);
		goto cleanup;
	}

cleanup:
	export_data_uninit (&data);
	return der;
}
#endif /* WITH_ASN1 */

static bool
export_pubkey (P11KitIter *iter,
	       p11_buffer *buf)
{
	CK_ATTRIBUTE template[] = {
		{ CKA_PUBLIC_KEY_INFO, },
		{ CKA_KEY_TYPE, },
	};
	CK_ATTRIBUTE *attrs = NULL, *attr;
	unsigned char *der = NULL;
	size_t n_der;
	bool ok = false;

	attrs = p11_attrs_buildn (NULL, template, 2);
	return_val_if_fail (attrs, false);

	if (p11_kit_iter_load_attributes (iter, attrs, p11_attrs_count (attrs)) != CKR_OK) {
		p11_message (_("failed to retrieve attributes"));
		goto cleanup;
	}

	attr = p11_attrs_find_valid (attrs, CKA_PUBLIC_KEY_INFO);
	if (attr) {
		der = attr->pValue;
		attr->pValue = NULL;
		n_der = attr->ulValueLen;
	} else {
#ifdef WITH_ASN1
		CK_KEY_TYPE type;

		if (!p11_attrs_find_ulong (attrs, CKA_KEY_TYPE, &type)) {
			p11_message (_("unable to determine key type"));
			goto cleanup;
		}

		der = export_pubkey_asn1 (iter, type, &n_der);
#else /* WITH_ASN1 */
		p11_message (_("ASN.1 support is not compiled in"));
		goto cleanup;
#endif /* !WITH_ASN1 */
	}

	if (!der || n_der == 0 ||
	    !p11_pem_write (der, n_der, "PUBLIC KEY", buf)) {
		p11_message (_("failed to export public key"));
		goto cleanup;
	}

	ok = true;

cleanup:
	p11_attrs_free (attrs);
	free (der);
	return ok;
}

/*
 * Attributes of a certificate needed to export it and, with --chain,
 * to find its issuer.  The subject and issuer are DER-encoded names;
 * they are compared byte for byte, without parsing the certificate
 * or verifying any signature.
 */
static const CK_ATTRIBUTE cert_template[] = {
	{ CKA_CERTIFICATE_TYPE, },
	{ CKA_VALUE, },
	{ CKA_SUBJECT, },
	{ CKA_ISSUER, },
	{ CKA_TRUSTED, },
};

static bool
certificate_attrs_valid (CK_ATTRIBUTE *attrs)
{
	CK_CERTIFICATE_TYPE cert_type;

	if (!p11_attrs_find_ulong (attrs, CKA_CERTIFICATE_TYPE, &cert_type) ||
	    cert_type != CKC_X_509) {
		p11_message (_("unrecognized certificate type"));
		return false;
	}

	if (!p11_attrs_find_valid (attrs, CKA_VALUE)) {
		p11_message (_("no valid certificate value"));
		return false;
	}

	return true;
}

static bool
write_certificate_pem (CK_ATTRIBUTE *attrs,
		       p11_buffer *buf)
{
	CK_ATTRIBUTE *attr = p11_attrs_find_valid (attrs, CKA_VALUE);

	if (!attr ||
	    !p11_pem_write (attr->pValue, attr->ulValueLen, "CERTIFICATE", buf)) {
		p11_message (_("failed to convert DER to PEM"));
		return false;
	}

	return true;
}

static bool
export_certificate (P11KitIter *iter,
		    p11_buffer *buf)
{
	CK_ATTRIBUTE template[] = {
		{ CKA_CERTIFICATE_TYPE, },
		{ CKA_VALUE, },
	};
	CK_ATTRIBUTE *attrs = NULL;
	bool ok = false;

	attrs = p11_attrs_buildn (NULL, template, 2);
	return_val_if_fail (attrs, false);

	if (p11_kit_iter_load_attributes (iter, attrs, p11_attrs_count (attrs)) != CKR_OK) {
		p11_message (_("failed to retrieve attributes"));
		goto cleanup;
	}

	if (!certificate_attrs_valid (attrs))
		goto cleanup;

	ok = write_certificate_pem (attrs, buf);

 cleanup:
	p11_attrs_free (attrs);
	return ok;
}

/* Load the certificate attributes of an arbitrary object on a session,
 * in the same way p11_kit_iter_load_attributes() does for the current
 * object of an iterator.  Attributes that the object does not have are
 * left with a NULL value. */
static CK_ATTRIBUTE *
load_certificate_attrs (CK_FUNCTION_LIST_PTR module,
			CK_SESSION_HANDLE session,
			CK_OBJECT_HANDLE object)
{
	CK_ATTRIBUTE *attrs;
	CK_ULONG i, count;
	CK_RV rv;

	attrs = p11_attrs_buildn (NULL, cert_template,
				  sizeof (cert_template) / sizeof (cert_template[0]));
	return_val_if_fail (attrs, NULL);
	count = p11_attrs_count (attrs);

	rv = (module->C_GetAttributeValue) (session, object, attrs, count);
	switch (rv) {
	case CKR_OK:
	case CKR_ATTRIBUTE_TYPE_INVALID:
	case CKR_ATTRIBUTE_SENSITIVE:
	case CKR_BUFFER_TOO_SMALL:
		break;
	default:
		p11_attrs_free (attrs);
		return NULL;
	}

	for (i = 0; i < count; i++) {
		if (attrs[i].ulValueLen == (CK_ULONG)-1 ||
		    attrs[i].ulValueLen == 0) {
			attrs[i].pValue = NULL;
			attrs[i].ulValueLen = 0;
		} else {
			attrs[i].pValue = malloc (attrs[i].ulValueLen);
			if (!attrs[i].pValue) {
				p11_attrs_free (attrs);
				return NULL;
			}
		}
	}

	rv = (module->C_GetAttributeValue) (session, object, attrs, count);
	switch (rv) {
	case CKR_OK:
	case CKR_ATTRIBUTE_TYPE_INVALID:
	case CKR_ATTRIBUTE_SENSITIVE:
		break;
	default:
		p11_attrs_free (attrs);
		return NULL;
	}

	for (i = 0; i < count; i++) {
		if (attrs[i].ulValueLen == (CK_ULONG)-1 ||
		    attrs[i].ulValueLen == 0) {
			free (attrs[i].pValue);
			attrs[i].pValue = NULL;
			attrs[i].ulValueLen = 0;
		}
	}

	return attrs;
}

static bool
attr_value_equal (const CK_ATTRIBUTE *one,
		  const CK_ATTRIBUTE *two)
{
	return one && two &&
		one->ulValueLen == two->ulValueLen &&
		memcmp (one->pValue, two->pValue, one->ulValueLen) == 0;
}

/* DER encodings of the certificates already in the chain, used to
 * avoid exporting a certificate twice and to detect cycles. */
typedef struct {
	unsigned char **values;
	size_t *lengths;
	size_t count;
	size_t allocated;
} SeenCertificates;

static bool
seen_certificates_contains (const SeenCertificates *seen,
			    const CK_ATTRIBUTE *value)
{
	size_t i;

	for (i = 0; i < seen->count; i++) {
		if (seen->lengths[i] == value->ulValueLen &&
		    memcmp (seen->values[i], value->pValue, value->ulValueLen) == 0)
			return true;
	}

	return false;
}

static bool
seen_certificates_add (SeenCertificates *seen,
		       const CK_ATTRIBUTE *value)
{
	unsigned char *copy;

	if (seen->count == seen->allocated) {
		size_t allocated = seen->allocated ? seen->allocated * 2 : 8;
		unsigned char **values;
		size_t *lengths;

		values = reallocarray (seen->values, allocated,
				       sizeof (unsigned char *));
		if (!values)
			return false;
		seen->values = values;

		lengths = reallocarray (seen->lengths, allocated,
					sizeof (size_t));
		if (!lengths)
			return false;
		seen->lengths = lengths;
		seen->allocated = allocated;
	}

	copy = malloc (value->ulValueLen);
	if (!copy)
		return false;
	memcpy (copy, value->pValue, value->ulValueLen);

	seen->values[seen->count] = copy;
	seen->lengths[seen->count] = value->ulValueLen;
	seen->count++;
	return true;
}

static void
seen_certificates_uninit (SeenCertificates *seen)
{
	size_t i;

	for (i = 0; i < seen->count; i++)
		free (seen->values[i]);
	free (seen->values);
	free (seen->lengths);
}

/*
 * Decide whether candidate is a better issuer than the current best.
 * Cross-signed certificates can share a subject; prefer a trusted
 * certificate, and otherwise the lexicographically smallest DER
 * encoding, so that the result does not depend on the order in which
 * the token returns the objects.
 */
static bool
issuer_candidate_is_better (CK_ATTRIBUTE *candidate,
			    CK_ATTRIBUTE *best)
{
	CK_ATTRIBUTE *candidate_value, *best_value;
	CK_BBOOL candidate_trusted = CK_FALSE, best_trusted = CK_FALSE;
	int cmp;

	if (!best)
		return true;

	p11_attrs_find_bool (candidate, CKA_TRUSTED, &candidate_trusted);
	p11_attrs_find_bool (best, CKA_TRUSTED, &best_trusted);
	if (candidate_trusted != best_trusted)
		return candidate_trusted == CK_TRUE;

	candidate_value = p11_attrs_find_valid (candidate, CKA_VALUE);
	best_value = p11_attrs_find_valid (best, CKA_VALUE);
	cmp = memcmp (candidate_value->pValue, best_value->pValue,
		      candidate_value->ulValueLen < best_value->ulValueLen ?
		      candidate_value->ulValueLen : best_value->ulValueLen);
	if (cmp != 0)
		return cmp < 0;
	return candidate_value->ulValueLen < best_value->ulValueLen;
}

/*
 * Find the issuer certificate on the same token: a certificate whose
 * subject equals the given issuer name.  On success *result holds the
 * attributes of the chosen certificate, or NULL if there is none.
 * *cycle is set when matching certificates exist but all of them are
 * already part of the chain.
 */
static bool
find_issuer_certificate (CK_FUNCTION_LIST_PTR module,
			 CK_SESSION_HANDLE session,
			 const CK_ATTRIBUTE *issuer,
			 const SeenCertificates *seen,
			 CK_ATTRIBUTE **result,
			 bool *cycle)
{
	CK_OBJECT_CLASS klass = CKO_CERTIFICATE;
	CK_ATTRIBUTE template[] = {
		{ CKA_CLASS, &klass, sizeof (klass) },
		{ CKA_SUBJECT, issuer->pValue, issuer->ulValueLen },
	};
	CK_OBJECT_HANDLE *objects = NULL;
	size_t count = 0, allocated = 0, i;
	CK_ATTRIBUTE *best = NULL;
	bool ok = false;
	CK_RV rv;

	*result = NULL;
	*cycle = false;

	rv = (module->C_FindObjectsInit) (session, template,
					  sizeof (template) / sizeof (template[0]));
	if (rv != CKR_OK) {
		p11_message (_("failed to find issuer certificate: %s"),
			     p11_kit_strerror (rv));
		return false;
	}

	for (;;) {
		CK_OBJECT_HANDLE batch[16];
		CK_ULONG n_batch = 0;

		rv = (module->C_FindObjects) (session, batch,
					      sizeof (batch) / sizeof (batch[0]),
					      &n_batch);
		if (rv != CKR_OK) {
			p11_message (_("failed to find issuer certificate: %s"),
				     p11_kit_strerror (rv));
			goto cleanup;
		}
		if (n_batch == 0)
			break;

		if (count + n_batch > allocated) {
			CK_OBJECT_HANDLE *grown;

			allocated = (count + n_batch) * 2;
			grown = reallocarray (objects, allocated,
					      sizeof (CK_OBJECT_HANDLE));
			if (!grown) {
				p11_message (_("failed to allocate memory"));
				goto cleanup;
			}
			objects = grown;
		}
		memcpy (objects + count, batch,
			n_batch * sizeof (CK_OBJECT_HANDLE));
		count += n_batch;
	}

	ok = true;

 cleanup:
	(module->C_FindObjectsFinal) (session);
	if (!ok) {
		free (objects);
		return false;
	}

	for (i = 0; i < count; i++) {
		CK_ATTRIBUTE *attrs, *value;
		CK_CERTIFICATE_TYPE cert_type;

		attrs = load_certificate_attrs (module, session, objects[i]);
		if (!attrs)
			continue;

		if (!p11_attrs_find_ulong (attrs, CKA_CERTIFICATE_TYPE, &cert_type) ||
		    cert_type != CKC_X_509 ||
		    !(value = p11_attrs_find_valid (attrs, CKA_VALUE))) {
			p11_attrs_free (attrs);
			continue;
		}

		if (seen_certificates_contains (seen, value)) {
			*cycle = true;
			p11_attrs_free (attrs);
			continue;
		}

		if (issuer_candidate_is_better (attrs, best)) {
			p11_attrs_free (best);
			best = attrs;
		} else {
			p11_attrs_free (attrs);
		}
	}

	free (objects);
	*result = best;
	return true;
}

#define MAX_CHAIN_LENGTH 64

/*
 * Export a certificate followed by its issuers, leaf first, until a
 * self-signed certificate is reached.  The issuers are looked up on
 * the same token as the matched certificate.  If the chain cannot be
 * completed, the certificates found so far are still written to buf,
 * a message is printed, and *complete is set to false.  Returns false
 * only on a hard error, in which case nothing should be output.
 */
static bool
export_certificate_chain (P11KitIter *iter,
			  p11_buffer *buf,
			  bool *complete)
{
	CK_FUNCTION_LIST_PTR module = p11_kit_iter_get_module (iter);
	CK_SESSION_HANDLE session = p11_kit_iter_get_session (iter);
	CK_ATTRIBUTE *attrs = NULL;
	SeenCertificates seen = { 0 };
	bool ok = false;
	size_t depth;

	*complete = false;

	attrs = p11_attrs_buildn (NULL, cert_template,
				  sizeof (cert_template) / sizeof (cert_template[0]));
	return_val_if_fail (attrs, false);

	if (p11_kit_iter_load_attributes (iter, attrs, p11_attrs_count (attrs)) != CKR_OK) {
		p11_message (_("failed to retrieve attributes"));
		goto cleanup;
	}

	if (!certificate_attrs_valid (attrs))
		goto cleanup;

	for (depth = 0; depth < MAX_CHAIN_LENGTH; depth++) {
		CK_ATTRIBUTE *subject, *issuer, *next = NULL;
		bool cycle = false;

		if (!write_certificate_pem (attrs, buf))
			goto cleanup;

		if (!seen_certificates_add (&seen,
					    p11_attrs_find_valid (attrs, CKA_VALUE))) {
			p11_message (_("failed to allocate memory"));
			goto cleanup;
		}

		subject = p11_attrs_find_valid (attrs, CKA_SUBJECT);
		issuer = p11_attrs_find_valid (attrs, CKA_ISSUER);
		if (!issuer) {
			p11_message (_("certificate has no issuer attribute, "
				       "chain is incomplete"));
			ok = true;
			goto cleanup;
		}

		/* A self-signed certificate ends the chain. */
		if (attr_value_equal (subject, issuer)) {
			*complete = true;
			ok = true;
			goto cleanup;
		}

		/* The iterator preloads its results and finishes its
		 * search before returning the first object (it is not
		 * created with P11_KIT_ITER_BUSY_SESSIONS), so the
		 * session can be used for another search here. */
		if (!find_issuer_certificate (module, session, issuer,
					      &seen, &next, &cycle))
			goto cleanup;

		if (!next) {
			if (cycle)
				p11_message (_("certificate chain contains a cycle, "
					       "chain is incomplete"));
			else
				p11_message (_("issuer certificate not found on the token, "
					       "chain is incomplete"));
			ok = true;
			goto cleanup;
		}

		p11_attrs_free (attrs);
		attrs = next;
	}

	p11_message (_("certificate chain is too long, chain is incomplete"));
	ok = true;

 cleanup:
	p11_attrs_free (attrs);
	seen_certificates_uninit (&seen);
	return ok;
}

static int
export_object (p11_tool *tool,
	       bool chain)
{
	int ret = 1;
	CK_RV rv;
	P11KitIter *iter = NULL;
	CK_OBJECT_CLASS klass;
	CK_ATTRIBUTE attr = { CKA_CLASS, &klass, sizeof (klass) };
	p11_buffer buf;
	bool complete = true;

	if (!p11_buffer_init (&buf, 0))
		return_val_if_reached (1);

	iter = p11_tool_begin_iter (tool, 0);
	if (iter == NULL) {
		p11_message (_("failed to initialize iterator"));
		return 1;
	}

	rv = p11_kit_iter_next (iter);
	if (rv != CKR_OK) {
		if (rv == CKR_CANCEL)
			p11_message (_("no matching object"));
		else
			p11_message (_("failed to find object: %s"),
				     p11_kit_strerror (rv));
		goto cleanup;
	}

	if (p11_kit_iter_get_attributes (iter, &attr, 1) != CKR_OK) {
		p11_message (_("failed to retrieve attribute of an object"));
		goto cleanup;
	}

	if (chain && klass != CKO_CERTIFICATE) {
		p11_message (_("--chain can only be used with a certificate"));
		goto cleanup;
	}

	switch (klass) {
	case CKO_CERTIFICATE:
		if (chain) {
			if (!export_certificate_chain (iter, &buf, &complete))
				goto cleanup;
		} else if (!export_certificate (iter, &buf)) {
			goto cleanup;
		}
		break;
	case CKO_PUBLIC_KEY:
		if (!export_pubkey (iter, &buf))
			goto cleanup;
		break;
	default:
		p11_message (_("unsupported object class"));
		goto cleanup;
	}

	if (fwrite (buf.data, 1, buf.len, stdout) != buf.len) {
		p11_message (_("failed to write PEM data to stdout"));
		goto cleanup;
	}

	ret = complete ? 0 : 1;

cleanup:
	p11_buffer_uninit (&buf);
	p11_tool_end_iter (tool, iter);

	return ret;
}

int
p11_kit_export_object (int argc,
		       char *argv[])
{
	int opt, ret = 2;
	bool login = false;
	bool chain = false;
	p11_tool *tool = NULL;
	const char *provider = NULL;

	enum {
		opt_verbose = 'v',
		opt_quiet = 'q',
		opt_help = 'h',
		opt_login = 'l',
		opt_provider = CHAR_MAX + 2,
		opt_chain = CHAR_MAX + 3,
	};

	struct option options[] = {
		{ "verbose", no_argument, NULL, opt_verbose },
		{ "quiet", no_argument, NULL, opt_quiet },
		{ "help", no_argument, NULL, opt_help },
		{ "login", no_argument, NULL, opt_login },
		{ "provider", required_argument, NULL, opt_provider },
		{ "chain", no_argument, NULL, opt_chain },
		{ 0 },
	};

	p11_tool_desc usages[] = {
		{ 0, "usage: p11-kit export-object pkcs11:token" },
		{ opt_login, "login to the token" },
		{ opt_provider, "specify the module to use" },
		{ opt_chain, "export the certificate chain" },
		{ 0 },
	};

	while ((opt = p11_tool_getopt (argc, argv, options)) != -1) {
		switch (opt) {
		case opt_verbose:
			p11_kit_be_loud ();
			break;
		case opt_quiet:
			p11_kit_be_quiet ();
			break;
		case opt_help:
			p11_tool_usage (usages, options);
			return 0;
		case opt_login:
			login = true;
			break;
		case opt_provider:
			provider = optarg;
			break;
		case opt_chain:
			chain = true;
			break;
		case '?':
			return 2;
		default:
			assert_not_reached ();
			break;
		}
	}

	argc -= optind;
	argv += optind;

	if (argc != 1) {
		p11_tool_usage (usages, options);
		return 2;
	}

	tool = p11_tool_new ();
	if (!tool) {
		p11_message (_("failed to allocate memory"));
		goto cleanup;
	}

	if (p11_tool_set_uri (tool, *argv, P11_KIT_URI_FOR_OBJECT_ON_TOKEN) != P11_KIT_URI_OK) {
		p11_message (_("failed to parse URI"));
		goto cleanup;
	}

	if (!p11_tool_set_provider (tool, provider)) {
		p11_message (_("failed to allocate memory"));
		goto cleanup;
	}

	p11_tool_set_login (tool, login);

	ret = export_object (tool, chain);

 cleanup:
	p11_tool_free (tool);

	return ret;
}

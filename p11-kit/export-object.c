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
#include "pkcs11x.h"
#include "options.h"
#include "tool.h"

#ifdef WITH_ASN1
#include "asn1.h"
#include "oid.h"
#endif

#include <assert.h>
#include <limits.h>
#include <stdint.h>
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

static bool
export_certificate (P11KitIter *iter,
		    p11_buffer *buf)
{
	CK_CERTIFICATE_TYPE cert_type;
	CK_ATTRIBUTE template[] = {
		{ CKA_CERTIFICATE_TYPE, },
		{ CKA_VALUE, },
	};
	CK_ATTRIBUTE *attrs = NULL, *attr;
	bool ok = false;

	attrs = p11_attrs_buildn (NULL, template, 2);
	return_val_if_fail (attrs, false);

	if (p11_kit_iter_load_attributes (iter, attrs, p11_attrs_count (attrs)) != CKR_OK) {
		p11_message (_("failed to retrieve attributes"));
		goto cleanup;
	}

	if (!p11_attrs_find_ulong (attrs, CKA_CERTIFICATE_TYPE, &cert_type) ||
	    cert_type != CKC_X_509) {
		p11_message (_("unrecognized certificate type"));
		goto cleanup;
	}

	attr = p11_attrs_find_valid (attrs, CKA_VALUE);
	if (!attr) {
		p11_message (_("no valid certificate value"));
		goto cleanup;
	}

	if (!p11_pem_write (attr->pValue, attr->ulValueLen, "CERTIFICATE", buf)) {
		p11_message (_("failed to convert DER to PEM"));
		goto cleanup;
	}

	ok = true;

 cleanup:
	p11_attrs_free (attrs);
	return ok;
}

/*
 * Exporting a certificate with its attached extensions (--stapled).
 *
 * Attached extensions are separate CKO_X_CERTIFICATE_EXTENSION objects
 * on the same token, matched to a certificate by the subject public
 * key info in their CKA_PUBLIC_KEY_INFO attribute; the CKA_VALUE of
 * such an object is the DER encoding of a single X.509 Extension.
 * This is the mechanism the trust module uses to let administrators
 * constrain a trust anchor (for example, restricting a CA certificate
 * to server authentication) without re-issuing it.
 *
 * Stapling merges those extensions into the certificate: an attached
 * extension replaces an existing extension with the same OID, and
 * attached extensions with a new OID are appended, in OID order so
 * that the result does not depend on the order in which the token
 * returns the objects.  Everything else in the certificate is copied
 * byte for byte, so the signature is left as it was and no longer
 * covers the modified tbsCertificate; as with "p11tool
 * --export-stapled", the result is meant for trust anchors, whose
 * signatures are not verified.
 *
 * The merging is done by splicing DER elements rather than decoding
 * and re-encoding the whole certificate, so that unrelated fields
 * cannot change encoding, and so that it also works in builds
 * without ASN.1 support.
 */

#define MAX_ATTACHED_EXTENSIONS 256

/* A single DER element, pointing into a buffer owned by the caller. */
typedef struct {
	unsigned char tag;
	const unsigned char *data;
	size_t len;
	size_t header_len;
	size_t content_len;
} DerElement;

static bool
parse_der_element (const unsigned char *data,
		   size_t len,
		   DerElement *element)
{
	size_t i;
	size_t length;
	unsigned int n;

	if (len < 2)
		return false;

	/* Only single-byte tags occur in certificates and extensions. */
	if ((data[0] & 0x1f) == 0x1f)
		return false;

	element->tag = data[0];
	element->data = data;

	if (data[1] < 0x80) {
		length = data[1];
		element->header_len = 2;
	} else {
		n = data[1] & 0x7f;
		/* Reject indefinite length and implausibly long lengths. */
		if (n == 0 || n > sizeof (size_t) || len < 2 + n)
			return false;
		length = 0;
		for (i = 0; i < n; i++) {
			if (length > (SIZE_MAX >> 8))
				return false;
			length = (length << 8) | data[2 + i];
		}
		element->header_len = 2 + n;
	}

	if (length > len - element->header_len)
		return false;

	element->content_len = length;
	element->len = element->header_len + length;
	return true;
}

/* Parse the element at data, requiring it to consume all of len. */
static bool
parse_der_element_full (const unsigned char *data,
			size_t len,
			DerElement *element)
{
	return parse_der_element (data, len, element) &&
		element->len == len;
}

static void
der_element_content (const DerElement *element,
		     const unsigned char **data,
		     size_t *len)
{
	*data = element->data + element->header_len;
	*len = element->content_len;
}

static bool
valid_oid_content (const unsigned char *data,
		   size_t len)
{
	size_t i;

	if (len == 0)
		return false;

	/* Each subidentifier is base-128 without a leading zero group,
	 * and the last byte must not have the continuation bit set. */
	for (i = 0; i < len; i++) {
		if (data[i] == 0x80 &&
		    (i == 0 || !(data[i - 1] & 0x80)))
			return false;
	}
	return !(data[len - 1] & 0x80);
}

/*
 * Validate that der is a single X.509 Extension:
 * SEQUENCE { extnID OID, critical BOOLEAN DEFAULT FALSE,
 *            extnValue OCTET STRING }
 * On success, oid points to the extnID element inside der.
 */
static bool
parse_extension (const unsigned char *der,
		 size_t len,
		 DerElement *oid)
{
	DerElement element;
	const unsigned char *data;
	size_t remaining;

	if (!parse_der_element_full (der, len, &element) ||
	    element.tag != 0x30)
		return false;

	der_element_content (&element, &data, &remaining);

	if (!parse_der_element (data, remaining, oid) ||
	    oid->tag != 0x06 ||
	    !valid_oid_content (oid->data + oid->header_len,
				oid->content_len))
		return false;
	data += oid->len;
	remaining -= oid->len;

	/* Optional critical flag. */
	if (remaining > 0 && data[0] == 0x01) {
		if (!parse_der_element (data, remaining, &element) ||
		    element.content_len != 1 ||
		    (element.data[element.header_len] != 0x00 &&
		     element.data[element.header_len] != 0xff))
			return false;
		data += element.len;
		remaining -= element.len;
	}

	if (!parse_der_element_full (data, remaining, &element) ||
	    element.tag != 0x04)
		return false;

	return true;
}

typedef struct {
	/* Elements of the certificate, pointing into its DER encoding. */
	DerElement tbs;
	DerElement spki;
	/* Existing extensions, or NULL count if there are none. */
	DerElement *extensions;
	size_t n_extensions;
} ParsedCertificate;

static void
parsed_certificate_uninit (ParsedCertificate *parsed)
{
	free (parsed->extensions);
	parsed->extensions = NULL;
	parsed->n_extensions = 0;
}

static bool
parse_existing_extensions (const DerElement *extensions_element,
			   ParsedCertificate *parsed)
{
	DerElement sequence;
	DerElement *extensions = NULL;
	const unsigned char *data;
	size_t remaining;
	size_t count = 0;
	size_t allocated = 0;

	/* extensions is [3] EXPLICIT SEQUENCE OF Extension. */
	if (!parse_der_element_full (extensions_element->data +
				     extensions_element->header_len,
				     extensions_element->content_len,
				     &sequence) ||
	    sequence.tag != 0x30)
		return false;

	der_element_content (&sequence, &data, &remaining);
	while (remaining > 0) {
		DerElement extension;
		DerElement oid;

		if (!parse_der_element (data, remaining, &extension) ||
		    !parse_extension (extension.data, extension.len, &oid)) {
			free (extensions);
			return false;
		}

		if (count == allocated) {
			size_t new_allocated = allocated ? allocated * 2 : 8;
			DerElement *new_extensions;

			new_extensions = realloc (extensions,
						  new_allocated *
						  sizeof (DerElement));
			if (!new_extensions) {
				free (extensions);
				return false;
			}
			extensions = new_extensions;
			allocated = new_allocated;
		}
		extensions[count++] = extension;
		data += extension.len;
		remaining -= extension.len;
	}

	parsed->extensions = extensions;
	parsed->n_extensions = count;
	return true;
}

/*
 * Locate the subject public key info and the existing extensions of
 * a certificate, validating the structure that stapling relies on:
 *
 * Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm,
 *                            signature }
 * TBSCertificate ::= SEQUENCE { version [0] EXPLICIT DEFAULT v1,
 *                               serialNumber, signature, issuer,
 *                               validity, subject,
 *                               subjectPublicKeyInfo,
 *                               issuerUniqueID [1] IMPLICIT OPTIONAL,
 *                               subjectUniqueID [2] IMPLICIT OPTIONAL,
 *                               extensions [3] EXPLICIT OPTIONAL }
 */
static bool
parse_certificate (const unsigned char *der,
		   size_t len,
		   ParsedCertificate *parsed)
{
	static const unsigned char tbs_tags[] = {
		0x02, /* serialNumber INTEGER */
		0x30, /* signature AlgorithmIdentifier */
		0x30, /* issuer Name */
		0x30, /* validity SEQUENCE */
		0x30, /* subject Name */
		0x30, /* subjectPublicKeyInfo SEQUENCE */
	};
	DerElement certificate;
	DerElement element;
	const unsigned char *data;
	size_t remaining;
	size_t i;
	int optional;

	memset (parsed, 0, sizeof (*parsed));

	if (!parse_der_element_full (der, len, &certificate) ||
	    certificate.tag != 0x30)
		return false;

	der_element_content (&certificate, &data, &remaining);

	if (!parse_der_element (data, remaining, &parsed->tbs) ||
	    parsed->tbs.tag != 0x30)
		return false;
	data += parsed->tbs.len;
	remaining -= parsed->tbs.len;

	/* signatureAlgorithm and signature BIT STRING. */
	if (!parse_der_element (data, remaining, &element) ||
	    element.tag != 0x30)
		return false;
	data += element.len;
	remaining -= element.len;

	if (!parse_der_element_full (data, remaining, &element) ||
	    element.tag != 0x03)
		return false;

	der_element_content (&parsed->tbs, &data, &remaining);

	/* Optional version. */
	if (remaining > 0 && data[0] == 0xa0) {
		DerElement version;

		if (!parse_der_element (data, remaining, &element) ||
		    !parse_der_element_full (element.data +
					     element.header_len,
					     element.content_len,
					     &version) ||
		    version.tag != 0x02 || version.content_len == 0)
			return false;
		data += element.len;
		remaining -= element.len;
	}

	for (i = 0; i < sizeof (tbs_tags); i++) {
		if (!parse_der_element (data, remaining, &element) ||
		    element.tag != tbs_tags[i])
			return false;
		if (i == sizeof (tbs_tags) - 1)
			parsed->spki = element;
		data += element.len;
		remaining -= element.len;
	}

	/* Optional [1], [2] and [3], in that order, at most once each. */
	optional = 0;
	while (remaining > 0) {
		int which;

		if (!parse_der_element (data, remaining, &element))
			goto fail;

		switch (element.tag) {
		case 0x81:
			which = 1;
			break;
		case 0x82:
			which = 2;
			break;
		case 0xa3:
			which = 3;
			break;
		default:
			goto fail;
		}
		if (which <= optional)
			goto fail;
		optional = which;

		if (element.tag == 0xa3 &&
		    !parse_existing_extensions (&element, parsed))
			goto fail;

		data += element.len;
		remaining -= element.len;
	}

	return true;

fail:
	parsed_certificate_uninit (parsed);
	return false;
}

typedef struct {
	unsigned char *der;
	size_t len;
	/* The extnID element, pointing into der. */
	DerElement oid;
	bool used;
} AttachedExtension;

static void
free_attached_extensions (AttachedExtension *attached,
			  size_t count)
{
	size_t i;

	if (!attached)
		return;
	for (i = 0; i < count; i++)
		free (attached[i].der);
	free (attached);
}

static int
compar_attached_extensions (const void *one,
			    const void *two)
{
	const AttachedExtension *a = one;
	const AttachedExtension *b = two;
	size_t len = a->oid.len < b->oid.len ? a->oid.len : b->oid.len;
	int ret = memcmp (a->oid.data, b->oid.data, len);

	if (ret != 0)
		return ret;
	if (a->oid.len < b->oid.len)
		return -1;
	if (a->oid.len > b->oid.len)
		return 1;
	return 0;
}

/*
 * Collect the attached extensions for a certificate from the token
 * the certificate was found on, matched by subject public key info.
 * Identical duplicates are dropped; two different extensions with
 * the same OID are an error, since there is no way to tell which
 * one should win.  The result is sorted by OID.
 */
static bool
load_attached_extensions (P11KitIter *iter,
			  const DerElement *spki,
			  AttachedExtension **attached_out,
			  size_t *count_out)
{
	CK_OBJECT_CLASS extension_class = CKO_X_CERTIFICATE_EXTENSION;
	CK_ATTRIBUTE match[] = {
		{ CKA_CLASS, &extension_class, sizeof (extension_class) },
		{ CKA_PUBLIC_KEY_INFO, (void *)spki->data, spki->len },
	};
	P11KitIter *ext_iter;
	AttachedExtension *attached = NULL;
	size_t count = 0;
	size_t allocated = 0;
	CK_RV rv;
	bool ok = false;

	*attached_out = NULL;
	*count_out = 0;

	ext_iter = p11_kit_iter_new (NULL, 0);
	if (!ext_iter) {
		p11_message (_("failed to allocate memory"));
		return false;
	}

	p11_kit_iter_add_filter (ext_iter, match, 2);
	p11_kit_iter_begin_with (ext_iter,
				 p11_kit_iter_get_module (iter),
				 0,
				 p11_kit_iter_get_session (iter));

	while ((rv = p11_kit_iter_next (ext_iter)) == CKR_OK) {
		CK_ATTRIBUTE template[] = {
			{ CKA_VALUE, },
		};
		CK_ATTRIBUTE *attrs;
		AttachedExtension entry;
		size_t i;
		bool duplicate = false;

		attrs = p11_attrs_buildn (NULL, template, 1);
		if (!attrs) {
			p11_message (_("failed to allocate memory"));
			goto cleanup;
		}

		rv = p11_kit_iter_load_attributes (ext_iter, attrs,
						   p11_attrs_count (attrs));
		if (rv != CKR_OK ||
		    !p11_attrs_find_valid (attrs, CKA_VALUE)) {
			p11_message (_("failed to retrieve attached "
				       "certificate extension"));
			p11_attrs_free (attrs);
			goto cleanup;
		}

		memset (&entry, 0, sizeof (entry));
		entry.der = attrs[0].pValue;
		entry.len = attrs[0].ulValueLen;
		attrs[0].pValue = NULL;
		p11_attrs_free (attrs);

		if (!parse_extension (entry.der, entry.len, &entry.oid)) {
			p11_message (_("invalid attached certificate "
				       "extension"));
			free (entry.der);
			goto cleanup;
		}

		for (i = 0; i < count; i++) {
			if (attached[i].oid.len != entry.oid.len ||
			    memcmp (attached[i].oid.data, entry.oid.data,
				    entry.oid.len) != 0)
				continue;
			if (attached[i].len == entry.len &&
			    memcmp (attached[i].der, entry.der,
				    entry.len) == 0) {
				duplicate = true;
			} else {
				p11_message (_("multiple attached "
					       "certificate extensions "
					       "with the same OID"));
				free (entry.der);
				goto cleanup;
			}
			break;
		}
		if (duplicate) {
			free (entry.der);
			continue;
		}

		if (count >= MAX_ATTACHED_EXTENSIONS) {
			p11_message (_("too many attached certificate "
				       "extensions"));
			free (entry.der);
			goto cleanup;
		}

		if (count == allocated) {
			size_t new_allocated = allocated ? allocated * 2 : 8;
			AttachedExtension *new_attached;

			new_attached = realloc (attached,
						new_allocated *
						sizeof (AttachedExtension));
			if (!new_attached) {
				p11_message (_("failed to allocate memory"));
				free (entry.der);
				goto cleanup;
			}
			attached = new_attached;
			allocated = new_allocated;
		}
		attached[count++] = entry;
	}

	if (rv != CKR_CANCEL) {
		p11_message (_("failed to load attached certificate "
			       "extensions: %s"),
			     p11_kit_strerror (rv));
		goto cleanup;
	}

	if (count > 1)
		qsort (attached, count, sizeof (AttachedExtension),
		       compar_attached_extensions);

	*attached_out = attached;
	*count_out = count;
	attached = NULL;
	ok = true;

cleanup:
	free_attached_extensions (attached, count);
	p11_kit_iter_free (ext_iter);
	return ok;
}

static void
buffer_add_der_header (p11_buffer *buf,
		       unsigned char tag,
		       size_t content_len)
{
	unsigned char header[2 + sizeof (size_t)];
	size_t n = 0;
	size_t i;

	header[0] = tag;
	if (content_len < 0x80) {
		header[1] = (unsigned char)content_len;
		p11_buffer_add (buf, header, 2);
		return;
	}

	for (i = content_len; i > 0; i >>= 8)
		n++;
	header[1] = (unsigned char)(0x80 | n);
	for (i = 0; i < n; i++)
		header[2 + i] = (unsigned char)
			(content_len >> (8 * (n - 1 - i)));
	p11_buffer_add (buf, header, 2 + n);
}

static size_t
der_header_len (size_t content_len)
{
	size_t n = 0;

	if (content_len < 0x80)
		return 2;
	for (; content_len > 0; content_len >>= 8)
		n++;
	return 2 + n;
}

static void
buffer_add_der_element (p11_buffer *buf,
			unsigned char tag,
			const unsigned char *content,
			size_t content_len)
{
	buffer_add_der_header (buf, tag, content_len);
	p11_buffer_add (buf, content, content_len);
}

/*
 * Build the stapled certificate: the original DER with the attached
 * extensions merged into tbsCertificate.extensions and the version
 * set to v3, as extensions require.  The caller frees the result.
 */
static unsigned char *
staple_extensions (const unsigned char *der,
		   size_t len,
		   const ParsedCertificate *parsed,
		   AttachedExtension *attached,
		   size_t n_attached,
		   size_t *len_out)
{
	static const unsigned char version_v3[] = {
		0xa0, 0x03, 0x02, 0x01, 0x02,
	};
	p11_buffer extensions;
	p11_buffer tbs;
	p11_buffer certificate;
	DerElement element;
	const unsigned char *data;
	size_t remaining;
	size_t i;
	unsigned char *result = NULL;

	if (!p11_buffer_init (&extensions, 0))
		return NULL;
	if (!p11_buffer_init (&tbs, 0)) {
		p11_buffer_uninit (&extensions);
		return NULL;
	}
	if (!p11_buffer_init (&certificate, 0)) {
		p11_buffer_uninit (&extensions);
		p11_buffer_uninit (&tbs);
		return NULL;
	}

	/* Existing extensions, with attached ones replacing any
	 * extension with the same OID in place.  Further existing
	 * duplicates of a replaced OID are dropped. */
	for (i = 0; i < parsed->n_extensions; i++) {
		const DerElement *existing = &parsed->extensions[i];
		DerElement oid;
		size_t j;
		bool replaced = false;

		/* Already validated by parse_certificate(). */
		if (!parse_extension (existing->data, existing->len, &oid))
			goto cleanup;

		for (j = 0; j < n_attached; j++) {
			if (attached[j].oid.len == oid.len &&
			    memcmp (attached[j].oid.data, oid.data,
				    oid.len) == 0) {
				if (!attached[j].used) {
					p11_buffer_add (&extensions,
							attached[j].der,
							attached[j].len);
					attached[j].used = true;
				}
				replaced = true;
				break;
			}
		}
		if (!replaced)
			p11_buffer_add (&extensions, existing->data,
					existing->len);
	}

	/* Attached extensions with a new OID, in OID order. */
	for (i = 0; i < n_attached; i++) {
		if (!attached[i].used)
			p11_buffer_add (&extensions, attached[i].der,
					attached[i].len);
	}

	/* Rebuild the tbsCertificate with a v3 version and the merged
	 * extensions, copying every other field byte for byte. */
	p11_buffer_add (&tbs, version_v3, sizeof (version_v3));

	der_element_content (&parsed->tbs, &data, &remaining);
	while (remaining > 0) {
		if (!parse_der_element (data, remaining, &element))
			goto cleanup;
		if (element.tag != 0xa0 && element.tag != 0xa3)
			p11_buffer_add (&tbs, element.data, element.len);
		data += element.len;
		remaining -= element.len;
	}

	/* [3] EXPLICIT SEQUENCE OF Extension. */
	buffer_add_der_header (&tbs, 0xa3,
			       der_header_len (extensions.len) +
			       extensions.len);
	buffer_add_der_element (&tbs, 0x30,
				extensions.data, extensions.len);

	buffer_add_der_header (&certificate, 0x30,
			       der_header_len (tbs.len) + tbs.len +
			       (len - (parsed->tbs.data - der) -
				parsed->tbs.len));
	buffer_add_der_element (&certificate, 0x30, tbs.data, tbs.len);

	/* signatureAlgorithm and signature, copied byte for byte. */
	p11_buffer_add (&certificate,
			parsed->tbs.data + parsed->tbs.len,
			len - (parsed->tbs.data - der) - parsed->tbs.len);

	if (p11_buffer_ok (&extensions) &&
	    p11_buffer_ok (&tbs) &&
	    p11_buffer_ok (&certificate))
		result = p11_buffer_steal (&certificate, len_out);

cleanup:
	p11_buffer_uninit (&extensions);
	p11_buffer_uninit (&tbs);
	p11_buffer_uninit (&certificate);
	return result;
}

static bool
export_certificate_stapled (P11KitIter *iter,
			    p11_buffer *buf)
{
	CK_CERTIFICATE_TYPE cert_type;
	CK_ATTRIBUTE template[] = {
		{ CKA_CERTIFICATE_TYPE, },
		{ CKA_VALUE, },
	};
	CK_ATTRIBUTE *attrs = NULL, *attr;
	ParsedCertificate parsed;
	AttachedExtension *attached = NULL;
	size_t n_attached = 0;
	unsigned char *stapled = NULL;
	size_t n_stapled = 0;
	bool ok = false;

	memset (&parsed, 0, sizeof (parsed));

	attrs = p11_attrs_buildn (NULL, template, 2);
	return_val_if_fail (attrs, false);

	if (p11_kit_iter_load_attributes (iter, attrs,
					  p11_attrs_count (attrs)) != CKR_OK) {
		p11_message (_("failed to retrieve attributes"));
		goto cleanup;
	}

	if (!p11_attrs_find_ulong (attrs, CKA_CERTIFICATE_TYPE, &cert_type) ||
	    cert_type != CKC_X_509) {
		p11_message (_("unrecognized certificate type"));
		goto cleanup;
	}

	attr = p11_attrs_find_valid (attrs, CKA_VALUE);
	if (!attr) {
		p11_message (_("no valid certificate value"));
		goto cleanup;
	}

	if (!parse_certificate (attr->pValue, attr->ulValueLen, &parsed)) {
		p11_message (_("failed to parse certificate"));
		goto cleanup;
	}

	if (!load_attached_extensions (iter, &parsed.spki,
				       &attached, &n_attached))
		goto cleanup;

	if (n_attached == 0) {
		/* Nothing attached; export the certificate as it is. */
		if (!p11_pem_write (attr->pValue, attr->ulValueLen,
				    "CERTIFICATE", buf)) {
			p11_message (_("failed to convert DER to PEM"));
			goto cleanup;
		}
		ok = true;
		goto cleanup;
	}

	stapled = staple_extensions (attr->pValue, attr->ulValueLen,
				     &parsed, attached, n_attached,
				     &n_stapled);
	if (!stapled) {
		p11_message (_("failed to attach certificate extensions"));
		goto cleanup;
	}

	if (!p11_pem_write (stapled, n_stapled, "CERTIFICATE", buf)) {
		p11_message (_("failed to convert DER to PEM"));
		goto cleanup;
	}

	ok = true;

cleanup:
	free (stapled);
	free_attached_extensions (attached, n_attached);
	parsed_certificate_uninit (&parsed);
	p11_attrs_free (attrs);
	return ok;
}

static int
export_object (p11_tool *tool,
	       bool stapled)
{
	int ret = 1;
	CK_RV rv;
	P11KitIter *iter = NULL;
	CK_OBJECT_CLASS klass;
	CK_ATTRIBUTE attr = { CKA_CLASS, &klass, sizeof (klass) };
	p11_buffer buf;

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

	if (stapled && klass != CKO_CERTIFICATE) {
		p11_message (_("--stapled can only be used with a certificate"));
		goto cleanup;
	}

	switch (klass) {
	case CKO_CERTIFICATE:
		if (stapled) {
			if (!export_certificate_stapled (iter, &buf))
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

	ret = 0;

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
	bool stapled = false;
	p11_tool *tool = NULL;
	const char *provider = NULL;

	enum {
		opt_verbose = 'v',
		opt_quiet = 'q',
		opt_help = 'h',
		opt_login = 'l',
		opt_provider = CHAR_MAX + 2,
		opt_stapled = CHAR_MAX + 4,
	};

	struct option options[] = {
		{ "verbose", no_argument, NULL, opt_verbose },
		{ "quiet", no_argument, NULL, opt_quiet },
		{ "help", no_argument, NULL, opt_help },
		{ "login", no_argument, NULL, opt_login },
		{ "provider", required_argument, NULL, opt_provider },
		{ "stapled", no_argument, NULL, opt_stapled },
		{ 0 },
	};

	p11_tool_desc usages[] = {
		{ 0, "usage: p11-kit export-object pkcs11:token" },
		{ opt_stapled, "export the certificate with attached extensions" },
		{ opt_login, "login to the token" },
		{ opt_provider, "specify the module to use" },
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
		case opt_stapled:
			stapled = true;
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

	ret = export_object (tool, stapled);

 cleanup:
	p11_tool_free (tool);

	return ret;
}

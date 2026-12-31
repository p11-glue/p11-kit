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
 *       above copyright notice, this list of conditions and the
 *       following disclaimer in the documentation and/or other
 *       materials provided with the distribution.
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
 */

#include "config.h"

#define P11_DEBUG_FLAG P11_DEBUG_TOOL

#include "asn1.h"
#include "check-revocation.h"
#include "compat.h"
#include "ct.h"
#include "debug.h"
#include "message.h"
#include "options.h"
#include "pem.h"
#include "pkcs11.h"
#include "pkcs11x.h"
#include "x509.h"

#include "p11-kit/p11-kit.h"

#include <errno.h>
#include <assert.h>
#include <getopt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef ENABLE_NLS
#include <libintl.h>
#define _(x) dgettext (PACKAGE_NAME, x)
#else
#define _(x) (x)
#endif

/*
 * 1.3.6.1.4.1.11129.2.4.2: signedCertificateTimestampList, the list of
 * SCTs embedded in a certificate (RFC 6962).  In the DER form expected
 * by the p11_oid_* helpers, with the tag and length octets included.
 */
static const unsigned char P11_OID_SCT_LIST[] =
	{ 0x06, 0x0A, 0x2B, 0x06, 0x01, 0x04, 0x01, 0xD6, 0x79, 0x02, 0x04, 0x02 };

/* A certificate loaded from a PEM file */
typedef struct {
	unsigned char *der;
	size_t der_len;
} loaded_cert;

static void
on_pem_block (const char *type,
              const unsigned char *contents,
              size_t length,
              void *user_data)
{
	loaded_cert *cert = user_data;
	ssize_t tlv_len;

	/* Only the first certificate in the file is used */
	if (cert->der != NULL)
		return;

	if (strcmp (type, "CERTIFICATE") != 0 &&
	    strcmp (type, "TRUSTED CERTIFICATE") != 0) {
		p11_debug ("skipping PEM block of type: %s", type);
		return;
	}

	/* An OpenSSL TRUSTED CERTIFICATE block carries extra data after
	 * the certificate itself, so take only the first TLV */
	tlv_len = p11_asn1_tlv_length (contents, length);
	if (tlv_len <= 0) {
		p11_message (_("invalid certificate in PEM block of type: %s"), type);
		return;
	}

	cert->der = memdup (contents, tlv_len);
	return_if_fail (cert->der != NULL);
	cert->der_len = tlv_len;
}

static bool
load_certificate (const char *path,
                  loaded_cert *cert)
{
	p11_mmap *map;
	void *data;
	size_t size;

	map = p11_mmap_open (path, NULL, &data, &size);
	if (map == NULL) {
		p11_message_err (errno, _("couldn't open and map file: %s"), path);
		return false;
	}

	p11_pem_parse (data, size, on_pem_block, cert);
	p11_mmap_close (map);

	if (cert->der == NULL) {
		p11_message (_("no certificate found in file: %s"), path);
		return false;
	}

	return true;
}

/*
 * Ask one module for the revocation status, trying each of its tokens
 * in turn.  Returns true when the module answers the query, with the
 * status reported in *server_auth.
 *
 * A module that doesn't know the revocation query, because it isn't
 * the p11-kit-trust module or was built without upki support, is
 * treated as not answering; real errors are reported as such, but do
 * not keep the remaining modules from being asked.
 */
static bool
query_revocation_status (CK_FUNCTION_LIST *module,
                         CK_ATTRIBUTE *template,
                         CK_ULONG template_len,
                         CK_TRUST *server_auth)
{
	CK_ATTRIBUTE get = { CKA_TRUST_SERVER_AUTH, NULL, 0 };
	CK_SESSION_HANDLE session = 0;
	CK_OBJECT_HANDLE object = 0;
	CK_SLOT_ID_PTR slots = NULL;
	CK_ULONG slot_count = 0;
	CK_ULONG object_count = 0;
	CK_ULONG i;
	CK_RV rv;
	bool find_active;
	bool found = false;

	rv = module->C_GetSlotList (CK_TRUE, NULL, &slot_count);
	if (rv != CKR_OK) {
		p11_message (_("couldn't get the slot list: %s"), p11_kit_strerror (rv));
		return false;
	}

	if (slot_count == 0) {
		p11_debug ("module exposes no tokens");
		return false;
	}

	slots = calloc (slot_count, sizeof (CK_SLOT_ID));
	return_val_if_fail (slots != NULL, false);

	rv = module->C_GetSlotList (CK_TRUE, slots, &slot_count);
	if (rv != CKR_OK) {
		p11_message (_("couldn't get the slot list: %s"), p11_kit_strerror (rv));
		free (slots);
		return false;
	}

	for (i = 0; !found && i < slot_count; i++) {
		find_active = false;

		rv = module->C_OpenSession (slots[i], CKF_SERIAL_SESSION, NULL, NULL, &session);
		if (rv != CKR_OK) {
			p11_message (_("couldn't open session: %s"), p11_kit_strerror (rv));
			continue;
		}

		rv = module->C_FindObjectsInit (session, template, template_len);
		if (rv == CKR_OK) {
			find_active = true;

		/* A module that doesn't know the vendor attributes of the
		 * revocation query rejects the template; that's not an
		 * error */
		} else if (rv == CKR_ATTRIBUTE_TYPE_INVALID ||
		           rv == CKR_TEMPLATE_INCONSISTENT) {
			p11_debug ("module doesn't know the revocation query");

		} else {
			p11_message (_("couldn't initialize the search: %s"), p11_kit_strerror (rv));
		}

		if (find_active) {
			object = 0;
			object_count = 0;

			rv = module->C_FindObjects (session, &object, 1, &object_count);
			if (rv != CKR_OK) {
				p11_message (_("couldn't search for objects: %s"), p11_kit_strerror (rv));

			/* No synthesized trust object means the module
			 * doesn't answer the query on this token, so try
			 * the next one */
			} else if (object_count == 1) {
				get.pValue = server_auth;
				get.ulValueLen = sizeof (*server_auth);

				rv = module->C_GetAttributeValue (session, object, &get, 1);
				if (rv == CKR_OK)
					found = true;
				else
					p11_message (_("couldn't get the revocation status: %s"),
					             p11_kit_strerror (rv));
			}
		}

		if (find_active)
			module->C_FindObjectsFinal (session);
		module->C_CloseSession (session);
	}

	free (slots);
	return found;
}

static int
check_revocation (const char *ee_path,
                  const char *issuer_path)
{
	CK_OBJECT_CLASS klass = CKO_TRUST;
	CK_ATTRIBUTE template[] = {
		{ CKA_CLASS, &klass, sizeof (klass) },
		{ CKA_SERIAL_NUMBER, NULL, 0 },
		{ CKA_X_ISSUER_PUBLIC_KEY_INFO, NULL, 0 },
		{ CKA_X_CT_TIMESTAMPS, NULL, 0 },
		/* The attribute the answer is reported in */
		{ CKA_TRUST_SERVER_AUTH, NULL, 0 },
	};
	loaded_cert ee = { NULL, 0 };
	loaded_cert issuer = { NULL, 0 };
	p11_dict *asn1_defs = NULL;
	asn1_node ee_asn = NULL;
	asn1_node issuer_asn = NULL;
	CK_FUNCTION_LIST **modules = NULL;
	CK_TRUST server_auth = CKT_TRUST_UNKNOWN;
	CK_ULONG template_len = sizeof (template) / sizeof (template[0]);
	unsigned char *ext;
	const unsigned char *spki;
	unsigned char *serial = NULL;
	unsigned char *timestamps = NULL;
	size_t serial_len = 0;
	size_t timestamps_len = 0;
	size_t spki_len = 0;
	size_t ext_len = 0;
	bool answered = false;
	const char *status;
	int start, end;
	int i;
	int ret = 1;

	if (!load_certificate (ee_path, &ee) ||
	    !load_certificate (issuer_path, &issuer))
		goto cleanup;

	asn1_defs = p11_asn1_defs_load ();
	return_val_if_fail (asn1_defs != NULL, 1);

	ee_asn = p11_asn1_decode (asn1_defs, "PKIX1.Certificate",
	                          ee.der, ee.der_len, NULL);
	issuer_asn = p11_asn1_decode (asn1_defs, "PKIX1.Certificate",
	                              issuer.der, issuer.der_len, NULL);
	if (ee_asn == NULL || issuer_asn == NULL) {
		p11_message (_("couldn't parse certificate in file: %s"),
		             ee_asn == NULL ? ee_path : issuer_path);
		goto cleanup;
	}

	/*
	 * The serial number of the end-entity certificate: the content
	 * octets of the INTEGER, without tag and length octets, as the
	 * module expects them (see common/pkcs11x.h)
	 */
	serial = p11_asn1_read (ee_asn, "tbsCertificate.serialNumber", &serial_len);
	if (serial == NULL || serial_len == 0) {
		p11_message (_("couldn't find the serial number in file: %s"), ee_path);
		goto cleanup;
	}

	/*
	 * The SubjectPublicKeyInfo of the issuer: the complete DER
	 * encoding, including the tag and length octets
	 */
	if (asn1_der_decoding_startEnd (issuer_asn, issuer.der, issuer.der_len,
	                                "tbsCertificate.subjectPublicKeyInfo",
	                                &start, &end) != ASN1_SUCCESS) {
		p11_message (_("couldn't find the subject public key info in file: %s"),
		             issuer_path);
		goto cleanup;
	}

	spki = issuer.der + start;
	spki_len = (end - start) + 1;

	/*
	 * The CT timestamps of the end-entity certificate, from the SCTs
	 * embedded in it.  Without any usable SCTs the certificate cannot
	 * be covered by the revocation data, so there is nothing to check.
	 */
	ext = p11_x509_find_extension (ee_asn, P11_OID_SCT_LIST,
	                               ee.der, ee.der_len, &ext_len);
	if (ext != NULL) {
		bool ok = p11_ct_extract_sct_list (asn1_defs, ext, ext_len, &timestamps, &timestamps_len);
		if (!ok) {
			p11_message (_("invalid signedCertificateTimestampList extension in file: %s"),
			             ee_path);
			goto cleanup;
		}
	}

	if (timestamps_len == 0) {
		p11_message (_("no embedded SCTs in certificate: %s"), ee_path);
		goto cleanup;
	}

	/*
	 * Ask the configured trust modules, the same ones the other
	 * subcommands work with, for the revocation status of the
	 * end-entity certificate.  The search template and the answer are
	 * documented with the CKA_X_* attributes in common/pkcs11x.h.
	 */
	template[1].pValue = serial;
	template[1].ulValueLen = serial_len;
	template[2].pValue = (void *) spki;
	template[2].ulValueLen = spki_len;
	template[3].pValue = timestamps;
	template[3].ulValueLen = timestamps_len;

	modules = p11_kit_modules_load_and_initialize (P11_KIT_MODULE_TRUSTED);
	if (modules == NULL) {
		p11_message (_("couldn't load the trust modules"));
		goto cleanup;
	}

	/* The first module that answers the query wins */
	for (i = 0; modules[i] != NULL; i++) {
		if (query_revocation_status (modules[i], template, template_len, &server_auth)) {
			answered = true;
			break;
		}
	}

	if (!answered) {
		if (i == 0)
			p11_message (_("no modules containing trust policy are registered"));
		else
			p11_message (_("no trust module returned a revocation status; "
			               "the p11-kit-trust module is probably built without upki support"));
		goto cleanup;
	}

	switch (server_auth) {
	case CKT_NOT_TRUSTED:
		status = _("revoked");
		break;
	case CKT_TRUSTED:
		status = _("not revoked");
		break;
	default:
		/* Not covered by the revocation data, or the status
		 * could not be determined */
		status = _("unknown");
		break;
	}

	printf ("%s: %s\n", ee_path, status);
	ret = 0;

cleanup:
	if (modules != NULL)
		p11_kit_modules_finalize_and_release (modules);

	free (timestamps);
	free (serial);
	p11_asn1_free (ee_asn);
	p11_asn1_free (issuer_asn);
	p11_dict_free (asn1_defs);
	free (ee.der);
	free (issuer.der);
	free (ext);

	return ret;
}

int
p11_trust_check_revocation (int argc,
                            char **argv)
{
	int opt = 0;

	enum {
		opt_verbose = 'v',
		opt_quiet = 'q',
		opt_help = 'h',
	};

	struct option options[] = {
		{ "verbose", no_argument, NULL, opt_verbose },
		{ "quiet", no_argument, NULL, opt_quiet },
		{ "help", no_argument, NULL, opt_help },
		{ 0 },
	};

	p11_tool_desc usages[] = {
		{ 0, "usage: trust check-revocation <end-entity> <issuer>" },
		{ 0, "Check the revocation status of an end-entity certificate," },
		{ 0, "given its PEM certificate and that of its issuer" },
		{ opt_verbose, "show verbose debug output", },
		{ opt_quiet, "suppress command output", },
		{ 0 },
	};

	while ((opt = p11_tool_getopt (argc, argv, options)) != -1) {
		switch (opt) {
		case opt_verbose:
		case opt_quiet:
			break;

		case 'h':
			p11_tool_usage (usages, options);
			exit (0);

		case '?':
			exit (2);

		default:
			assert_not_reached ();
			break;
		}
	}

	if (argc - optind != 2) {
		p11_message (_("two arguments required: an end-entity certificate and its issuer"));
		exit (2);
	}

	return check_revocation (argv[optind], argv[optind + 1]);
}

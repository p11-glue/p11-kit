/*
 * Copyright (c) 2011, Collabora Ltd.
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
 * Author: Stef Walter <stefw@collabora.co.uk>
 */

#define P11_KIT_DISABLE_DEPRECATED

#include "config.h"

#include "test-trust.h"

#include "attrs.h"
#include "compat.h"
#include "debug.h"
#include "dict.h"
#include "extract.h"
#include "message.h"
#include "mock.h"
#include "path.h"
#include "pkcs11.h"
#include "pkcs11x.h"
#include "oid.h"
#include "test.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

struct {
	CK_FUNCTION_LIST module;
	p11_enumerate ex;
	char *directory;
} test;

static void
setup (void *unused)
{
	CK_RV rv;

	mock_module_reset ();
	memcpy (&test.module, &mock_module, sizeof (CK_FUNCTION_LIST));
	rv = test.module.C_Initialize (NULL);
	assert_num_eq (CKR_OK, rv);

	p11_enumerate_init (&test.ex);
	test.ex.flags |= P11_ENUMERATE_CORRELATE;

	test.directory = p11_test_directory ("test-extract");
}

static void
teardown (void *unused)
{
	CK_RV rv;

	if (rmdir (test.directory) < 0)
		assert_not_reached ();
	free (test.directory);

	p11_enumerate_cleanup (&test.ex);

	rv = test.module.C_Finalize (NULL);
	assert_num_eq (CKR_OK, rv);
}

static CK_OBJECT_CLASS certificate_class = CKO_CERTIFICATE;
static CK_CERTIFICATE_TYPE x509_type = CKC_X_509;

static CK_ATTRIBUTE cacert3_authority_attrs[] = {
	{ CKA_VALUE, (void *)test_cacert3_ca_der, sizeof (test_cacert3_ca_der) },
	{ CKA_CLASS, &certificate_class, sizeof (certificate_class) },
	{ CKA_CERTIFICATE_TYPE, &x509_type, sizeof (x509_type) },
	{ CKA_LABEL, "Cacert3 Here", 12 },
	{ CKA_SUBJECT, (void *)test_cacert3_ca_subject, sizeof (test_cacert3_ca_subject) },
	{ CKA_ID, "ID1", 3 },
	{ CKA_INVALID },
};

/*
 * The labels below sort in the opposite order to the certificate
 * subjects, so that the sorted tests can tell whether the output is
 * ordered by subject rather than by label.  The DER encoding of the
 * CAcert subject sorts before the VeriSign subject.
 */
static CK_ATTRIBUTE cacert3_sorted_attrs[] = {
	{ CKA_VALUE, (void *)test_cacert3_ca_der, sizeof (test_cacert3_ca_der) },
	{ CKA_CLASS, &certificate_class, sizeof (certificate_class) },
	{ CKA_CERTIFICATE_TYPE, &x509_type, sizeof (x509_type) },
	{ CKA_LABEL, "Zzz Cacert3", 11 },
	{ CKA_SUBJECT, (void *)test_cacert3_ca_subject, sizeof (test_cacert3_ca_subject) },
	{ CKA_INVALID },
};

static CK_ATTRIBUTE verisign_sorted_attrs[] = {
	{ CKA_VALUE, (void *)verisign_v1_ca, sizeof (verisign_v1_ca) },
	{ CKA_CLASS, &certificate_class, sizeof (certificate_class) },
	{ CKA_CERTIFICATE_TYPE, &x509_type, sizeof (x509_type) },
	{ CKA_LABEL, "Aaa Verisign", 12 },
	{ CKA_SUBJECT, (void *)verisign_v1_ca_subject, sizeof (verisign_v1_ca_subject) },
	{ CKA_INVALID },
};

static CK_ATTRIBUTE cacert3_same_label_attrs[] = {
	{ CKA_VALUE, (void *)test_cacert3_ca_der, sizeof (test_cacert3_ca_der) },
	{ CKA_CLASS, &certificate_class, sizeof (certificate_class) },
	{ CKA_CERTIFICATE_TYPE, &x509_type, sizeof (x509_type) },
	{ CKA_LABEL, "Same Label", 10 },
	{ CKA_SUBJECT, (void *)test_cacert3_ca_subject, sizeof (test_cacert3_ca_subject) },
	{ CKA_INVALID },
};

static CK_ATTRIBUTE verisign_same_label_attrs[] = {
	{ CKA_VALUE, (void *)verisign_v1_ca, sizeof (verisign_v1_ca) },
	{ CKA_CLASS, &certificate_class, sizeof (certificate_class) },
	{ CKA_CERTIFICATE_TYPE, &x509_type, sizeof (x509_type) },
	{ CKA_LABEL, "Same Label", 10 },
	{ CKA_SUBJECT, (void *)verisign_v1_ca_subject, sizeof (verisign_v1_ca_subject) },
	{ CKA_INVALID },
};

static CK_ATTRIBUTE cacert3_b_label_attrs[] = {
	{ CKA_VALUE, (void *)test_cacert3_ca_der, sizeof (test_cacert3_ca_der) },
	{ CKA_CLASS, &certificate_class, sizeof (certificate_class) },
	{ CKA_CERTIFICATE_TYPE, &x509_type, sizeof (x509_type) },
	{ CKA_LABEL, "B Label", 7 },
	{ CKA_SUBJECT, (void *)test_cacert3_ca_subject, sizeof (test_cacert3_ca_subject) },
	{ CKA_INVALID },
};

static CK_ATTRIBUTE cacert3_a_label_attrs[] = {
	{ CKA_VALUE, (void *)test_cacert3_ca_der, sizeof (test_cacert3_ca_der) },
	{ CKA_CLASS, &certificate_class, sizeof (certificate_class) },
	{ CKA_CERTIFICATE_TYPE, &x509_type, sizeof (x509_type) },
	{ CKA_LABEL, "A Label", 7 },
	{ CKA_SUBJECT, (void *)test_cacert3_ca_subject, sizeof (test_cacert3_ca_subject) },
	{ CKA_INVALID },
};

static CK_ATTRIBUTE certificate_filter[] = {
	{ CKA_CLASS, &certificate_class, sizeof (certificate_class) },
	{ CKA_INVALID },
};

static char *
read_output (const char *path)
{
	FILE *file;
	long length;
	char *data;

	file = fopen (path, "r");
	assert_ptr_not_null (file);
	assert_num_eq (0, fseek (file, 0, SEEK_END));
	length = ftell (file);
	assert (length >= 0);
	assert_num_eq (0, fseek (file, 0, SEEK_SET));

	data = malloc (length + 1);
	assert_ptr_not_null (data);
	assert_num_eq (length, fread (data, 1, length, file));
	data[length] = '\0';
	fclose (file);
	return data;
}

static void
assert_output_order (const char *path,
                     const char *first,
                     const char *second)
{
	char *data;
	char *at_first;
	char *at_second;

	data = read_output (path);
	at_first = strstr (data, first);
	at_second = strstr (data, second);
	assert_ptr_not_null (at_first);
	assert_ptr_not_null (at_second);
	assert_ptr_cmp (at_first, <, at_second);
	free (data);
}

static void
test_file (void)
{
	char *destination;
	bool ret;

	mock_module_add_object (MOCK_SLOT_ONE_ID, cacert3_authority_attrs);

	p11_kit_iter_add_filter (test.ex.iter, certificate_filter, 1);
	p11_kit_iter_begin_with (test.ex.iter, &test.module, 0, 0);

	if (asprintf (&destination, "%s/%s", test.directory, "extract.pem") < 0)
		assert_not_reached ();

	ret = p11_extract_pem_bundle (&test.ex, destination);
	assert_num_eq (true, ret);

	test_check_file (test.directory, "extract.pem", SRCDIR "/trust/fixtures/cacert3.pem");

	free (destination);
}

static void
test_file_multiple (void)
{
	char *destination;
	bool ret;

	mock_module_add_object (MOCK_SLOT_ONE_ID, cacert3_authority_attrs);
	mock_module_add_object (MOCK_SLOT_ONE_ID, cacert3_authority_attrs);

	p11_kit_iter_add_filter (test.ex.iter, certificate_filter, 1);
	p11_kit_iter_begin_with (test.ex.iter, &test.module, 0, 0);

	if (asprintf (&destination, "%s/%s", test.directory, "extract.pem") < 0)
		assert_not_reached ();

	ret = p11_extract_pem_bundle (&test.ex, destination);
	assert_num_eq (true, ret);

	test_check_file (test.directory, "extract.pem", SRCDIR "/trust/fixtures/cacert3-twice.pem");

	free (destination);
}

static void
test_file_without (void)
{
	char *destination;
	bool ret;

	p11_kit_iter_add_filter (test.ex.iter, certificate_filter, 1);
	p11_kit_iter_begin_with (test.ex.iter, &test.module, 0, 0);

	if (asprintf (&destination, "%s/%s", test.directory, "extract.pem") < 0)
		assert_not_reached ();

	ret = p11_extract_pem_bundle (&test.ex, destination);
	assert_num_eq (true, ret);

	test_check_data (test.directory, "extract.pem", "", 0);

	free (destination);
}

static void
test_directory (void)
{
	bool ret;

	mock_module_add_object (MOCK_SLOT_ONE_ID, cacert3_authority_attrs);
	mock_module_add_object (MOCK_SLOT_ONE_ID, cacert3_authority_attrs);

	p11_kit_iter_add_filter (test.ex.iter, certificate_filter, 1);
	p11_kit_iter_begin_with (test.ex.iter, &test.module, 0, 0);

	/* Yes, this is a race, and why you shouldn't build software as root */
	if (rmdir (test.directory) < 0)
		assert_not_reached ();

	ret = p11_extract_pem_directory (&test.ex, test.directory);
	assert_num_eq (true, ret);

	test_check_directory (test.directory, ("Cacert3_Here.pem", "Cacert3_Here.1.pem", NULL));
	test_check_file (test.directory, "Cacert3_Here.pem", SRCDIR "/trust/fixtures/cacert3.pem");
	test_check_file (test.directory, "Cacert3_Here.1.pem", SRCDIR "/trust/fixtures/cacert3.pem");
}

static void
test_directory_empty (void)
{
	bool ret;

	p11_kit_iter_add_filter (test.ex.iter, certificate_filter, 1);
	p11_kit_iter_begin_with (test.ex.iter, &test.module, 0, 0);

	/* Yes, this is a race, and why you shouldn't build software as root */
	if (rmdir (test.directory) < 0)
		assert_not_reached ();

	ret = p11_extract_pem_directory (&test.ex, test.directory);
	assert_num_eq (true, ret);

	test_check_directory (test.directory, (NULL, NULL));
}

static void
test_directory_hash (void)
{
	bool ret;

	mock_module_add_object (MOCK_SLOT_ONE_ID, cacert3_authority_attrs);
	mock_module_add_object (MOCK_SLOT_ONE_ID, cacert3_authority_attrs);

	p11_kit_iter_add_filter (test.ex.iter, certificate_filter, 1);
	p11_kit_iter_begin_with (test.ex.iter, &test.module, 0, 0);

	/* Yes, this is a race, and why you shouldn't build software as root */
	if (rmdir (test.directory) < 0)
		assert_not_reached ();

	ret = p11_extract_pem_directory_hash (&test.ex, test.directory);
	assert_num_eq (true, ret);

#ifdef OS_UNIX
	test_check_directory (test.directory, ("Cacert3_Here.pem", "Cacert3_Here.1.pem",
					       "e5662767.1", "e5662767.0", "590d426f.1", "590d426f.0",
					       NULL));
#else
	test_check_directory (test.directory, ("Cacert3_Here.pem", "Cacert3_Here.1.pem",
					       NULL));
#endif
	test_check_file (test.directory, "Cacert3_Here.pem", SRCDIR "/trust/fixtures/cacert3.pem");
	test_check_file (test.directory, "Cacert3_Here.1.pem", SRCDIR "/trust/fixtures/cacert3.pem");
#ifdef OS_UNIX
	test_check_symlink (test.directory, "e5662767.0", "Cacert3_Here.pem");
	test_check_symlink (test.directory, "e5662767.1", "Cacert3_Here.1.pem");
	test_check_symlink (test.directory, "590d426f.0", "Cacert3_Here.pem");
	test_check_symlink (test.directory, "590d426f.1", "Cacert3_Here.1.pem");
#endif
}

static void
test_bundle_sorted (void)
{
	char *destination;
	bool ret;

	/* Added in reverse subject order on purpose */
	mock_module_add_object (MOCK_SLOT_ONE_ID, verisign_sorted_attrs);
	mock_module_add_object (MOCK_SLOT_ONE_ID, cacert3_sorted_attrs);

	p11_kit_iter_add_filter (test.ex.iter, certificate_filter, 1);
	p11_kit_iter_begin_with (test.ex.iter, &test.module, 0, 0);
	test.ex.flags |= P11_EXTRACT_COMMENT;

	if (asprintf (&destination, "%s/%s", test.directory, "extract.pem") < 0)
		assert_not_reached ();

	ret = p11_extract_pem_bundle (&test.ex, destination);
	assert_num_eq (true, ret);
	assert_output_order (destination, "# Zzz Cacert3", "# Aaa Verisign");
	assert_num_eq (0, unlink (destination));

	free (destination);
}

static void
test_bundle_sorted_reverse (void)
{
	char *destination;
	bool ret;

	/* The opposite addition order must give the same output order */
	mock_module_add_object (MOCK_SLOT_ONE_ID, cacert3_sorted_attrs);
	mock_module_add_object (MOCK_SLOT_ONE_ID, verisign_sorted_attrs);

	p11_kit_iter_add_filter (test.ex.iter, certificate_filter, 1);
	p11_kit_iter_begin_with (test.ex.iter, &test.module, 0, 0);
	test.ex.flags |= P11_EXTRACT_COMMENT;

	if (asprintf (&destination, "%s/%s", test.directory, "extract.pem") < 0)
		assert_not_reached ();

	ret = p11_extract_pem_bundle (&test.ex, destination);
	assert_num_eq (true, ret);
	assert_output_order (destination, "# Zzz Cacert3", "# Aaa Verisign");
	assert_num_eq (0, unlink (destination));

	free (destination);
}

static void
test_openssl_bundle_sorted (void)
{
	char *destination;
	bool ret;

	mock_module_add_object (MOCK_SLOT_ONE_ID, verisign_sorted_attrs);
	mock_module_add_object (MOCK_SLOT_ONE_ID, cacert3_sorted_attrs);

	p11_kit_iter_add_filter (test.ex.iter, certificate_filter, 1);
	p11_kit_iter_begin_with (test.ex.iter, &test.module, 0, 0);
	test.ex.flags |= P11_EXTRACT_COMMENT;

	if (asprintf (&destination, "%s/%s", test.directory, "extract.pem") < 0)
		assert_not_reached ();

	ret = p11_extract_openssl_bundle (&test.ex, destination);
	assert_num_eq (true, ret);
	assert_output_order (destination, "# Zzz Cacert3", "# Aaa Verisign");
	assert_num_eq (0, unlink (destination));

	free (destination);
}

static void
test_bundle_sorted_duplicate (void)
{
	char *destination;
	bool ret;

	/*
	 * The same certificate twice, with different labels: subject,
	 * issuer and value all tie, so the remaining attributes have
	 * to break the tie deterministically.
	 */
	mock_module_add_object (MOCK_SLOT_ONE_ID, cacert3_b_label_attrs);
	mock_module_add_object (MOCK_SLOT_ONE_ID, cacert3_a_label_attrs);

	p11_kit_iter_add_filter (test.ex.iter, certificate_filter, 1);
	p11_kit_iter_begin_with (test.ex.iter, &test.module, 0, 0);
	test.ex.flags |= P11_EXTRACT_COMMENT;

	if (asprintf (&destination, "%s/%s", test.directory, "extract.pem") < 0)
		assert_not_reached ();

	ret = p11_extract_pem_bundle (&test.ex, destination);
	assert_num_eq (true, ret);
	assert_output_order (destination, "# A Label", "# B Label");
	assert_num_eq (0, unlink (destination));

	free (destination);
}

static void
test_directory_sorted (void)
{
	char *path;
	char *data;
	bool ret;

	/*
	 * Both certificates have the same label, so which one gets the
	 * plain file name and which gets the .1 suffix must not depend
	 * on the order they were found in.
	 */
	mock_module_add_object (MOCK_SLOT_ONE_ID, verisign_same_label_attrs);
	mock_module_add_object (MOCK_SLOT_ONE_ID, cacert3_same_label_attrs);

	p11_kit_iter_add_filter (test.ex.iter, certificate_filter, 1);
	p11_kit_iter_begin_with (test.ex.iter, &test.module, 0, 0);

	if (rmdir (test.directory) < 0)
		assert_not_reached ();

	ret = p11_extract_pem_directory (&test.ex, test.directory);
	assert_num_eq (true, ret);

	test_check_directory (test.directory, ("Same_Label.pem", "Same_Label.1.pem", NULL));
	test_check_file (test.directory, "Same_Label.pem", SRCDIR "/trust/fixtures/cacert3.pem");

	if (asprintf (&path, "%s/%s", test.directory, "Same_Label.1.pem") < 0)
		assert_not_reached ();
	data = read_output (path);
	assert (strstr (data, "MIICPDCCAaUCED9pHoGc8JpK83P") != NULL);
	free (data);
	assert_num_eq (0, unlink (path));
	free (path);
}

int
main (int argc,
      char *argv[])
{
	mock_module_init ();

	p11_fixture (setup, teardown);
	p11_test (test_file, "/pem/test_file");
	p11_test (test_file_multiple, "/pem/test_file_multiple");
	p11_test (test_file_without, "/pem/test_file_without");
	p11_test (test_directory, "/pem/test_directory");
	p11_test (test_directory_empty, "/pem/test_directory_empty");
	p11_test (test_directory_hash, "/pem/test_directory_hash");
	p11_test (test_bundle_sorted, "/pem/test_bundle_sorted");
	p11_test (test_bundle_sorted_reverse, "/pem/test_bundle_sorted_reverse");
	p11_test (test_openssl_bundle_sorted, "/openssl/test_bundle_sorted");
	p11_test (test_bundle_sorted_duplicate, "/pem/test_bundle_sorted_duplicate");
	p11_test (test_directory_sorted, "/pem/test_directory_sorted");
	return p11_test_run (argc, argv);
}

#include "enumerate.c"
#include "extract-pem.c"
#include "extract-openssl.c"
#include "save.c"

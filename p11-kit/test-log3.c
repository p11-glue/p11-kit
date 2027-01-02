/*
 * Copyright (c) 2013-2023 Red Hat Inc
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
 * Authors: Stef Walter <stefw@redhat.com>
 *          Jakub Jelen <jjelen@redhat.com>
 */

#include "config.h"
#include "test.h"

#include "dict.h"
#include "library.h"
#include "log.h"
#include "mock.h"
#include "modules.h"
#include "p11-kit.h"
#include "virtual.h"

#include <errno.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#ifdef OS_UNIX
#include <unistd.h>
#endif

static CK_FUNCTION_LIST_PTR
setup_mock_module (CK_SESSION_HANDLE *session)
{
	CK_FUNCTION_LIST_PTR module;
	CK_RV rv;

	p11_lock ();
	p11_log_force = true;

	rv = p11_module_load_inlock_reentrant ((CK_FUNCTION_LIST_PTR)&mock_module_v3, 0, &module);
	assert (rv == CKR_OK);
	assert_ptr_not_null (module);
	assert (p11_virtual_is_wrapper (module));

	p11_unlock ();

	rv = p11_kit_module_initialize (module);
	assert (rv == CKR_OK);

	if (session) {
		rv = (module->C_OpenSession) (MOCK_SLOT_ONE_ID,
		                              CKF_RW_SESSION | CKF_SERIAL_SESSION,
		                              NULL, NULL, session);
		assert (rv == CKR_OK);
	}

	return module;
}

static void
teardown_mock_module (CK_FUNCTION_LIST_PTR module)
{
	CK_RV rv;

	rv = p11_kit_module_finalize (module);
	assert (rv == CKR_OK);

	p11_lock ();

	rv = p11_module_release_inlock_reentrant (module);
	assert (rv == CKR_OK);

	p11_unlock ();
}

/* Bring in all the mock module tests */
#include "test-mock.c"

#ifdef OS_UNIX

static void
test_pin_not_logged (void)
{
	CK_FUNCTION_LIST_3_0_PTR module;
	CK_SESSION_HANDLE session = 0;
	CK_RV init_token, init_pin, set_pin, login, login_user, no_pin;
	char output[4096];
	size_t length;
	FILE *file;
	int saved;

	module = (CK_FUNCTION_LIST_3_0_PTR)setup_mock_module (&session);

	file = tmpfile ();
	assert_ptr_not_null (file);
	saved = dup (STDERR_FILENO);
	assert (saved >= 0);

	/* No assertions while stderr is redirected */
	fflush (stderr);
	dup2 (fileno (file), STDERR_FILENO);
	p11_log_output = true;

	no_pin = (module->C_Login) (session, CKU_USER, NULL, 0);
	login = (module->C_Login) (session, CKU_USER, (CK_UTF8CHAR_PTR)"booo", 4);
	(module->C_Logout) (session);
	login_user = (module->C_LoginUser) (session, CKU_USER, (CK_UTF8CHAR_PTR)"booo", 4,
	                                    (CK_UTF8CHAR_PTR)"yeah", 4);
	set_pin = (module->C_SetPIN) (session, (CK_UTF8CHAR_PTR)"booo", 4,
	                              (CK_UTF8CHAR_PTR)"TEST PIN", 8);
	init_pin = (module->C_InitPIN) (session, (CK_UTF8CHAR_PTR)"TEST PIN", 8);
	init_token = (module->C_InitToken) (MOCK_SLOT_ONE_ID, (CK_UTF8CHAR_PTR)"TEST PIN", 8,
	                                    (CK_UTF8CHAR_PTR)"TEST LABEL                      ");

	p11_log_output = false;
	fflush (stderr);
	dup2 (saved, STDERR_FILENO);
	close (saved);

	rewind (file);
	length = fread (output, 1, sizeof (output) - 1, file);
	output[length] = '\0';
	fclose (file);

	assert_num_eq (no_pin, CKR_PIN_INCORRECT);
	assert_num_eq (login, CKR_OK);
	assert_num_eq (login_user, CKR_OK);
	assert_num_eq (set_pin, CKR_OK);
	assert_num_eq (init_pin, CKR_OK);
	assert_num_eq (init_token, CKR_OK);

	assert (strstr (output, "booo") == NULL);
	assert (strstr (output, "TEST PIN") == NULL);

	assert_ptr_not_null (strstr (output, "  IN: pPin = (0) NOTHING\n"));
	assert_ptr_not_null (strstr (output, "  IN: pPin = (4) NOT-PRINTED\n"));
	assert_ptr_not_null (strstr (output, "  IN: pin = (4) NOT-PRINTED\n"));
	assert_ptr_not_null (strstr (output, "  IN: username = (4) \"yeah\"\n"));
	assert_ptr_not_null (strstr (output, "  IN: pOldPin = (4) NOT-PRINTED\n"));
	assert_ptr_not_null (strstr (output, "  IN: pNewPin = (8) NOT-PRINTED\n"));
	assert_ptr_not_null (strstr (output, "  IN: pPin = (8) NOT-PRINTED\n"));

	teardown_mock_module ((CK_FUNCTION_LIST_PTR)module);
}

#endif /* OS_UNIX */

static const CK_VERSION test_version_three = {CRYPTOKI_VERSION_MAJOR, CRYPTOKI_VERSION_MINOR};

int
main (int argc,
      char *argv[])
{
	p11_library_init ();
	mock_module_init ();

	test_mock_add_tests ("/log3", &test_version_three);
#ifdef OS_UNIX
	p11_test (test_pin_not_logged, "/log3/test_pin_not_logged");
#endif

	p11_kit_be_quiet ();
	p11_log_output = false;

	return p11_test_run (argc, argv);
}

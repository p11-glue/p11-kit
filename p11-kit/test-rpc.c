/*
 * Copyright (c) 2012 Stefan Walter
 * Copyright (C) 2012-2017 Red Hat Inc.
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
 * Author: Stef Walter <stef@thewalter.net>
 */

#include "config.h"
#include "test.h"

#include "debug.h"
#include "library.h"
#include "message.h"
#include "mock.h"
#include "p11-kit.h"
#include "private.h"
#include "rpc.h"
#include "rpc-attribute.h"
#include "rpc-mechanism.h"
#include "rpc-message.h"
#include "virtual.h"

#include <sys/types.h>
#ifdef OS_UNIX
#include <sys/wait.h>
#endif
#include <assert.h>
#include <limits.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#ifdef OS_UNIX
#include <unistd.h>
#endif

#define ELEMS(x) (sizeof (x) / sizeof (x[0]))

static p11_virtual base;
static unsigned int rpc_initialized = 0;

static CK_RV
rpc_initialize (p11_rpc_client_vtable *vtable,
                void *init_reserved)
{
	assert_str_eq (vtable->data, "vtable-data");
	assert_num_cmp (p11_forkid, !=, rpc_initialized);
	rpc_initialized = p11_forkid;

	return CKR_OK;
}

static CK_RV
rpc_authenticate (p11_rpc_client_vtable *vtable,
		  uint8_t *version)
{
	assert_str_eq (vtable->data, "vtable-data");
	assert_ptr_not_null (version);

	return CKR_OK;
}

static CK_RV
rpc_initialize_fails (p11_rpc_client_vtable *vtable,
                      void *init_reserved)
{
	assert_str_eq (vtable->data, "vtable-data");
	assert_num_cmp (p11_forkid, !=, rpc_initialized);
	return CKR_FUNCTION_FAILED;
}

static CK_RV
rpc_initialize_device_removed (p11_rpc_client_vtable *vtable,
                               void *init_reserved)
{
	assert_str_eq (vtable->data, "vtable-data");
	assert_num_cmp (p11_forkid, !=, rpc_initialized);
	return CKR_DEVICE_REMOVED;
}

static CK_RV
rpc_transport (p11_rpc_client_vtable *vtable,
               p11_buffer *request,
               p11_buffer *response)
{
	bool ret;

	assert_str_eq (vtable->data, "vtable-data");

	/* Just pass directly to the server code */
	ret = p11_rpc_server_handle (&base.funcs, request, response);
	assert (ret == true);

	return CKR_OK;
}

static void
rpc_finalize (p11_rpc_client_vtable *vtable,
              void *fini_reserved)
{
	assert_str_eq (vtable->data, "vtable-data");
	assert_num_cmp (p11_forkid, ==, rpc_initialized);
	rpc_initialized = 0;
}

static void
test_initialize (void *module)
{
	p11_rpc_client_vtable vtable = { "vtable-data", rpc_initialize, rpc_authenticate, rpc_transport, rpc_finalize };
	p11_virtual mixin;
	bool ret;
	CK_RV rv;

	/* Build up our own function list */
	rpc_initialized = 0;
	p11_virtual_init (&base, &p11_virtual_base, module, NULL);

	ret = p11_rpc_client_init (&mixin, &vtable);
	assert_num_eq (true, ret);

	rv = mixin.funcs.C_Initialize (&mixin.funcs, NULL);
	assert (rv == CKR_OK);
	assert_num_eq (p11_forkid, rpc_initialized);

	rv = mixin.funcs.C_Finalize (&mixin.funcs, NULL);
	assert (rv == CKR_OK);
	assert_num_cmp (p11_forkid, !=, rpc_initialized);

	p11_virtual_uninit (&mixin);
}

static void
test_not_initialized (void *module)
{
	p11_rpc_client_vtable vtable = { "vtable-data", rpc_initialize, rpc_authenticate, rpc_transport, rpc_finalize };
	p11_virtual mixin;
	CK_INFO info;
	bool ret;
	CK_RV rv;

	/* Build up our own function list */
	rpc_initialized = 0;
	p11_virtual_init (&base, &p11_virtual_base, module, NULL);

	ret = p11_rpc_client_init (&mixin, &vtable);
	assert_num_eq (true, ret);

	rv = (mixin.funcs.C_GetInfo) (&mixin.funcs, &info);
	assert (rv == CKR_CRYPTOKI_NOT_INITIALIZED);

	p11_virtual_uninit (&mixin);
}

static void
test_initialize_fails_on_client (void *module)
{
	p11_rpc_client_vtable vtable = { "vtable-data", rpc_initialize_fails, rpc_authenticate, rpc_transport, rpc_finalize };
	p11_virtual mixin;
	bool ret;
	CK_RV rv;

	/* Build up our own function list */
	rpc_initialized = 0;
	p11_virtual_init (&base, &p11_virtual_base, module, NULL);

	ret = p11_rpc_client_init (&mixin, &vtable);
	assert_num_eq (true, ret);

	rv = (mixin.funcs.C_Initialize) (&mixin.funcs, NULL);
	assert (rv == CKR_FUNCTION_FAILED);
	assert_num_eq (0, rpc_initialized);

	p11_virtual_uninit (&mixin);
}

static CK_RV
rpc_transport_fails (p11_rpc_client_vtable *vtable,
                     p11_buffer *request,
                     p11_buffer *response)
{
	return CKR_FUNCTION_REJECTED;
}

static void
test_transport_fails (void *module)
{
	p11_rpc_client_vtable vtable = { "vtable-data", rpc_initialize, rpc_authenticate, rpc_transport_fails, rpc_finalize };
	p11_virtual mixin;
	bool ret;
	CK_RV rv;

	/* Build up our own function list */
	rpc_initialized = 0;
	p11_virtual_init (&base, &p11_virtual_base, module, NULL);

	ret = p11_rpc_client_init (&mixin, &vtable);
	assert_num_eq (true, ret);

	rv = (mixin.funcs.C_Initialize) (&mixin.funcs, NULL);
	assert (rv == CKR_FUNCTION_REJECTED);
	assert_num_eq (0, rpc_initialized);

	p11_virtual_uninit (&mixin);
}

static void
test_initialize_fails_on_server (void *module)
{
	p11_rpc_client_vtable vtable = { "vtable-data", rpc_initialize, rpc_authenticate, rpc_transport, rpc_finalize };
	p11_virtual mixin;
	bool ret;
	CK_RV rv;

	/* Build up our own function list */
	p11_virtual_init (&base, &p11_virtual_base, module, NULL);
	base.funcs.C_Initialize = mock_X_Initialize__fails;

	ret = p11_rpc_client_init (&mixin, &vtable);
	assert_num_eq (true, ret);

	rv = (mixin.funcs.C_Initialize) (&mixin.funcs, NULL);
	assert (rv == CKR_FUNCTION_FAILED);
	assert_num_eq (0, rpc_initialized);

	p11_virtual_uninit (&mixin);
}

static CK_RV
rpc_transport_bad_parse (p11_rpc_client_vtable *vtable,
                         p11_buffer *request,
                         p11_buffer *response)
{
	int rc;

	assert_str_eq (vtable->data, "vtable-data");

	/* Just zero bytes is an invalid message */
	rc = p11_buffer_reset (response, 2);
	assert (rc >= 0);

	memset (response->data, 0, 2);
	response->len = 2;
	return CKR_OK;
}

static void
test_transport_bad_parse (void *module)
{
	p11_rpc_client_vtable vtable = { "vtable-data", rpc_initialize, rpc_authenticate, rpc_transport_bad_parse, rpc_finalize };
	p11_virtual mixin;
	bool ret;
	CK_RV rv;

	/* Build up our own function list */
	rpc_initialized = 0;
	p11_virtual_init (&base, &p11_virtual_base, module, NULL);

	ret = p11_rpc_client_init (&mixin, &vtable);
	assert_num_eq (true, ret);

	p11_kit_be_quiet ();

	rv = (mixin.funcs.C_Initialize) (&mixin.funcs, NULL);
	assert (rv == CKR_DEVICE_ERROR);
	assert_num_eq (0, rpc_initialized);

	p11_message_loud ();
	p11_virtual_uninit (&mixin);
}

static CK_RV
rpc_transport_short_error (p11_rpc_client_vtable *vtable,
                           p11_buffer *request,
                           p11_buffer *response)
{
	int rc;

	unsigned char data[] = {
		0x00, 0x00, 0x00, 0x00,       /* RPC_CALL_ERROR */
		0x00, 0x00, 0x00, 0x01, 0x75, /* signature 'u' */
		0x00, 0x01,                   /* short error */
	};

	assert_str_eq (vtable->data, "vtable-data");

	rc = p11_buffer_reset (response, sizeof (data));
	assert (rc >= 0);

	memcpy (response->data, data, sizeof (data));
	response->len = sizeof (data);
	return CKR_OK;
}

static void
test_transport_short_error (void *module)
{
	p11_rpc_client_vtable vtable = { "vtable-data", rpc_initialize, rpc_authenticate, rpc_transport_short_error, rpc_finalize };
	p11_virtual mixin;
	bool ret;
	CK_RV rv;

	/* Build up our own function list */
	p11_virtual_init (&base, &p11_virtual_base, module, NULL);

	ret = p11_rpc_client_init (&mixin, &vtable);
	assert_num_eq (true, ret);

	p11_kit_be_quiet ();

	rv = (mixin.funcs.C_Initialize) (&mixin.funcs, NULL);
	assert (rv == CKR_DEVICE_ERROR);
	assert_num_eq (0, rpc_initialized);

	p11_message_loud ();
	p11_virtual_uninit (&mixin);
}

static CK_RV
rpc_transport_invalid_error (p11_rpc_client_vtable *vtable,
                             p11_buffer *request,
                             p11_buffer *response)
{
	int rc;

	unsigned char data[] = {
		0x00, 0x00, 0x00, 0x00,       /* RPC_CALL_ERROR */
		0x00, 0x00, 0x00, 0x01, 0x75, /* signature 'u' */
		0x00, 0x00, 0x00, 0x00,       /* a CKR_OK error*/
		0x00, 0x00, 0x00, 0x00,
	};

	assert_str_eq (vtable->data, "vtable-data");

	rc = p11_buffer_reset (response, sizeof (data));
	assert (rc >= 0);
	memcpy (response->data, data, sizeof (data));
	response->len = sizeof (data);
	return CKR_OK;
}

static void
test_transport_invalid_error (void *module)
{
	p11_rpc_client_vtable vtable = { "vtable-data", rpc_initialize, rpc_authenticate, rpc_transport_invalid_error, rpc_finalize };
	p11_virtual mixin;
	bool ret;
	CK_RV rv;

	/* Build up our own function list */
	p11_virtual_init (&base, &p11_virtual_base, module, NULL);

	ret = p11_rpc_client_init (&mixin, &vtable);
	assert_num_eq (true, ret);

	p11_kit_be_quiet ();

	rv = (mixin.funcs.C_Initialize) (&mixin.funcs, NULL);
	assert (rv == CKR_DEVICE_ERROR);
	assert_num_eq (0, rpc_initialized);

	p11_message_loud ();
	p11_virtual_uninit (&mixin);
}

static CK_RV
rpc_transport_wrong_response (p11_rpc_client_vtable *vtable,
                              p11_buffer *request,
                              p11_buffer *response)
{
	int rc;

	unsigned char data[] = {
		0x00, 0x00, 0x00, 0x02,       /* RPC_CALL_C_Finalize */
		0x00, 0x00, 0x00, 0x00,       /* signature '' */
	};

	assert_str_eq (vtable->data, "vtable-data");

	rc = p11_buffer_reset (response, sizeof (data));
	assert (rc >= 0);
	memcpy (response->data, data, sizeof (data));
	response->len = sizeof (data);
	return CKR_OK;
}

static void
test_transport_wrong_response (void *module)
{
	p11_rpc_client_vtable vtable = { "vtable-data", rpc_initialize, rpc_authenticate, rpc_transport_wrong_response, rpc_finalize };
	p11_virtual mixin;
	bool ret;
	CK_RV rv;

	/* Build up our own function list */
	p11_virtual_init (&base, &p11_virtual_base, module, NULL);

	ret = p11_rpc_client_init (&mixin, &vtable);
	assert_num_eq (true, ret);

	p11_kit_be_quiet ();

	rv = (mixin.funcs.C_Initialize) (&mixin.funcs, NULL);
	assert (rv == CKR_DEVICE_ERROR);
	assert_num_eq (0, rpc_initialized);

	p11_message_loud ();
	p11_virtual_uninit (&mixin);
}

static CK_RV
rpc_transport_bad_contents (p11_rpc_client_vtable *vtable,
                            p11_buffer *request,
                            p11_buffer *response)
{
	int rc;

	unsigned char data[] = {
		0x00, 0x00, 0x00, 0x02,       /* RPC_CALL_C_GetInfo */
		0x00, 0x00, 0x00, 0x05,       /* signature 'vsusv' */
		'v', 's', 'u', 's', 'v',
		0x00, 0x00, 0x00, 0x00,       /* invalid data */
	};

	assert_str_eq (vtable->data, "vtable-data");

	rc = p11_buffer_reset (response, sizeof (data));
	assert (rc >= 0);
	memcpy (response->data, data, sizeof (data));
	response->len = sizeof (data);
	return CKR_OK;
}

static void
test_transport_bad_contents (void *module)
{
	p11_rpc_client_vtable vtable = { "vtable-data", rpc_initialize, rpc_authenticate, rpc_transport_bad_contents, rpc_finalize };
	p11_virtual mixin;
	bool ret;
	CK_RV rv;

	/* Build up our own function list */
	p11_virtual_init (&base, &p11_virtual_base, module, NULL);

	ret = p11_rpc_client_init (&mixin, &vtable);
	assert_num_eq (true, ret);

	p11_kit_be_quiet ();

	rv = (mixin.funcs.C_Initialize) (&mixin.funcs, NULL);
	assert (rv == CKR_DEVICE_ERROR);
	assert_num_eq (0, rpc_initialized);

	p11_message_loud ();
	p11_virtual_uninit (&mixin);
}

static p11_rpc_client_vtable test_normal_vtable = {
	NULL,
	rpc_initialize,
	rpc_authenticate,
	rpc_transport,
	rpc_finalize,
};

static p11_rpc_client_vtable test_device_removed_vtable = {
	NULL,
	rpc_initialize_device_removed,
	rpc_authenticate,
	rpc_transport,
	rpc_finalize,
};

static void
mixin_free (void *data)
{
	p11_virtual *mixin = data;
	p11_virtual_uninit (mixin);
	free (mixin);
}

static CK_FUNCTION_LIST_PTR
setup_test_rpc_module (p11_rpc_client_vtable *vtable,
                       CK_FUNCTION_LIST_3_2 *module_template,
                       CK_SESSION_HANDLE *session)
{
	CK_FUNCTION_LIST *rpc_module;
	p11_virtual *mixin;
	CK_RV rv;

	/* Build up our own function list */
	p11_virtual_init (&base, &p11_virtual_base, module_template, NULL);

	mixin = calloc (1, sizeof (p11_virtual));
	assert (mixin != NULL);

	vtable->data = "vtable-data";
	if (!p11_rpc_client_init (mixin, vtable))
		assert_not_reached ();

	rpc_module = p11_virtual_wrap (mixin, mixin_free);
	assert_ptr_not_null (rpc_module);

	rv = p11_kit_module_initialize (rpc_module);
	assert (rv == CKR_OK);

	if (session) {
		rv = (rpc_module->C_OpenSession) (MOCK_SLOT_ONE_ID, CKF_RW_SESSION | CKF_SERIAL_SESSION,
		                                  NULL, NULL, session);
		assert (rv == CKR_OK);
	}

	return rpc_module;
}

static CK_FUNCTION_LIST *
setup_mock_module (CK_SESSION_HANDLE *session)
{
	return setup_test_rpc_module (&test_normal_vtable, &mock_module_v3, session);
}

static void
teardown_mock_module (CK_FUNCTION_LIST *rpc_module)
{
	p11_kit_module_finalize (rpc_module);
	p11_virtual_unwrap (rpc_module);
}

static void
test_get_info_stand_in (void *module)
{
	CK_FUNCTION_LIST_PTR rpc_module;
	CK_INFO info;
	CK_RV rv;
	char *string;

	rpc_module = setup_test_rpc_module (&test_device_removed_vtable,
	                                    module, NULL);

	rv = (rpc_module->C_GetInfo) (&info);
	assert (rv == CKR_OK);

	assert_num_eq (CRYPTOKI_VERSION_MAJOR, info.cryptokiVersion.major);
	assert_num_eq (CRYPTOKI_VERSION_MINOR, info.cryptokiVersion.minor);
	string = p11_kit_space_strdup (info.manufacturerID, sizeof (info.manufacturerID));
	assert_str_eq ("p11-kit", string);
	free (string);
	string = p11_kit_space_strdup (info.libraryDescription, sizeof (info.libraryDescription));
	assert_str_eq ("p11-kit (no connection)", string);
	free (string);
	assert_num_eq (0, info.flags);
	assert_num_eq (1, info.libraryVersion.major);
	assert_num_eq (1, info.libraryVersion.minor);

	teardown_mock_module (rpc_module);
}

static void
test_get_slot_list_no_device (void *module)
{
	CK_FUNCTION_LIST_PTR rpc_module;
	CK_SLOT_ID slot_list[8];
	CK_ULONG count;
	CK_RV rv;

	rpc_module = setup_test_rpc_module (&test_device_removed_vtable,
	                                    module, NULL);

	rv = (rpc_module->C_GetSlotList) (CK_TRUE, NULL, &count);
	assert (rv == CKR_OK);
	assert_num_eq (0, count);
	rv = (rpc_module->C_GetSlotList) (CK_FALSE, NULL, &count);
	assert (rv == CKR_OK);
	assert_num_eq (0, count);

	count = 8;
	rv = (rpc_module->C_GetSlotList) (CK_TRUE, slot_list, &count);
	assert (rv == CKR_OK);
	assert_num_eq (0, count);

	count = 8;
	rv = (rpc_module->C_GetSlotList) (CK_FALSE, slot_list, &count);
	assert (rv == CKR_OK);
	assert_num_eq (0, count);

	teardown_mock_module (rpc_module);
}

static void *
invoke_in_thread (void *arg)
{
	CK_FUNCTION_LIST *rpc_module = arg;
	CK_INFO info;
	CK_RV rv;

	rv = (rpc_module->C_GetInfo) (&info);
	assert_num_eq (rv, CKR_OK);

	assert (memcmp (info.manufacturerID, MOCK_INFO.manufacturerID,
	                sizeof (info.manufacturerID)) == 0);

	return NULL;
}

static p11_mutex_t delay_mutex;

static CK_RV
delayed_C_GetInfo (CK_INFO_PTR info)
{
	CK_RV rv;

	p11_sleep_ms (rand () % 100);

	p11_mutex_lock (&delay_mutex);
	rv = mock_C_GetInfo (info);
	p11_mutex_unlock (&delay_mutex);

	return rv;
}

static void
test_simultaneous_functions (void *module)
{
	CK_FUNCTION_LIST_3_2 real_module;
	CK_FUNCTION_LIST *rpc_module;
	const int num_threads = 128;
	p11_thread_t threads[num_threads];
	int i, ret;

	p11_mutex_init (&delay_mutex);

	memcpy (&real_module, module, sizeof (CK_FUNCTION_LIST));
	real_module.C_GetInfo = delayed_C_GetInfo;

	rpc_module = setup_test_rpc_module (&test_normal_vtable,
	                                    &real_module, NULL);

	/* Make the invoked function (above) wait */
	p11_mutex_lock (&delay_mutex);

	for (i = 0; i < num_threads; i++) {
		ret = p11_thread_create (threads + i, invoke_in_thread, rpc_module);
		assert_num_eq (0, ret);
	}

	/* Let the invoked functions return */
	p11_mutex_unlock (&delay_mutex);

	for (i = 0; i < num_threads; i++)
		p11_thread_join (threads[i]);

	teardown_mock_module (rpc_module);
	p11_mutex_uninit (&delay_mutex);
}

static void
test_mechanism_unsupported (void *module)
{
	CK_FUNCTION_LIST_PTR rpc_module;
	CK_SESSION_HANDLE session;
	CK_MECHANISM mech;
	CK_RV rv;

	rpc_module = setup_test_rpc_module (&test_normal_vtable,
	                                    module, &session);

	memset (&mech, 0, sizeof(mech));

	/*
	 * This mechanism is not supported by the remote mock module,
	 * but it should be able to return an error through RPC.
	 */
	mech.mechanism = CKM_RSA_PKCS_KEY_PAIR_GEN;

	rv = (rpc_module->C_DigestInit) (session, &mech);
	assert_num_eq (rv, CKR_MECHANISM_INVALID);

	teardown_mock_module (rpc_module);
}

/*
 * Round trip a mechanism parameter through its serializer, the same way
 * the server does it: decode once with a NULL value to learn how much
 * space the parameter needs, then decode again into that space.
 */
static void *
roundtrip_mechanism_value (p11_rpc_value_encoder encode,
			   p11_rpc_value_decoder decode,
			   const void *value,
			   CK_ULONG value_length,
			   p11_buffer *buffer)
{
	CK_ULONG decoded_length = 0;
	size_t offset = 0;
	void *decoded;

	p11_buffer_init (buffer, 0);

	encode (buffer, value, value_length);
	assert (!p11_buffer_failed (buffer));

	assert (decode (buffer, &offset, NULL, &decoded_length));
	assert_num_eq (decoded_length, value_length);

	decoded = malloc (decoded_length);
	assert_ptr_not_null (decoded);

	offset = 0;
	assert (decode (buffer, &offset, decoded, &decoded_length));

	return decoded;
}

/*
 * The byte arrays a decoded parameter points at live in the buffer, so
 * it is only released once the caller is done looking at them.
 */
static void
finish_roundtrip (p11_buffer *buffer,
		  void *decoded)
{
	free (decoded);
	p11_buffer_uninit (buffer);
}

static void
test_mechanism_value_flat (void)
{
	static const CK_BYTE iv[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
	CK_RC2_CBC_PARAMS rc2 = { 64, { 1, 2, 3, 4, 5, 6, 7, 8 } };
	CK_RC5_MAC_GENERAL_PARAMS rc5 = { 32, 12, 8 };
	CK_TLS_MAC_PARAMS tls_mac = { CKM_SHA256, 12, 1 };
	CK_RC2_CBC_PARAMS *rc2_out;
	CK_RC5_MAC_GENERAL_PARAMS *rc5_out;
	CK_TLS_MAC_PARAMS *tls_mac_out;
	p11_buffer buffer;

	rc2_out = roundtrip_mechanism_value (p11_rpc_buffer_add_rc2_cbc_mechanism_value,
					     p11_rpc_buffer_get_rc2_cbc_mechanism_value,
					     &rc2, sizeof (rc2), &buffer);
	assert_num_eq (rc2_out->ulEffectiveBits, 64);
	assert (memcmp (rc2_out->iv, iv, sizeof (iv)) == 0);
	finish_roundtrip (&buffer, rc2_out);

	rc5_out = roundtrip_mechanism_value (p11_rpc_buffer_add_rc5_mac_general_mechanism_value,
					     p11_rpc_buffer_get_rc5_mac_general_mechanism_value,
					     &rc5, sizeof (rc5), &buffer);
	assert_num_eq (rc5_out->ulWordsize, 32);
	assert_num_eq (rc5_out->ulRounds, 12);
	assert_num_eq (rc5_out->ulMacLength, 8);
	finish_roundtrip (&buffer, rc5_out);

	tls_mac_out = roundtrip_mechanism_value (p11_rpc_buffer_add_tls_mac_mechanism_value,
						 p11_rpc_buffer_get_tls_mac_mechanism_value,
						 &tls_mac, sizeof (tls_mac), &buffer);
	assert_num_eq (tls_mac_out->prfHashMechanism, CKM_SHA256);
	assert_num_eq (tls_mac_out->ulMacLength, 12);
	assert_num_eq (tls_mac_out->ulServerOrClient, 1);
	finish_roundtrip (&buffer, tls_mac_out);
}

static void
test_mechanism_value_byte_arrays (void)
{
	CK_BYTE shared[] = { 9, 8, 7 };
	CK_BYTE public_data[] = { 1, 1, 2, 3, 5 };
	CK_BYTE salt[] = { 4, 4, 4, 4 };
	CK_BYTE info[] = { 7 };
	CK_ECMQV_DERIVE_PARAMS ecmqv;
	CK_HKDF_PARAMS hkdf;
	CK_ECMQV_DERIVE_PARAMS *ecmqv_out;
	CK_HKDF_PARAMS *hkdf_out;
	p11_buffer buffer;

	memset (&ecmqv, 0, sizeof (ecmqv));
	ecmqv.kdf = CKD_SHA256_KDF;
	ecmqv.pSharedData = shared;
	ecmqv.ulSharedDataLen = sizeof (shared);
	ecmqv.pPublicData = public_data;
	ecmqv.ulPublicDataLen = sizeof (public_data);
	ecmqv.ulPrivateDataLen = 32;
	ecmqv.hPrivateData = 0x11;
	ecmqv.pPublicData2 = public_data;
	ecmqv.ulPublicDataLen2 = sizeof (public_data);
	ecmqv.publicKey = 0x22;

	ecmqv_out = roundtrip_mechanism_value (p11_rpc_buffer_add_ecmqv_derive_mechanism_value,
					       p11_rpc_buffer_get_ecmqv_derive_mechanism_value,
					       &ecmqv, sizeof (ecmqv), &buffer);
	assert_num_eq (ecmqv_out->kdf, CKD_SHA256_KDF);
	assert_num_eq (ecmqv_out->ulSharedDataLen, sizeof (shared));
	assert (memcmp (ecmqv_out->pSharedData, shared, sizeof (shared)) == 0);
	assert_num_eq (ecmqv_out->ulPublicDataLen2, sizeof (public_data));
	assert (memcmp (ecmqv_out->pPublicData2, public_data, sizeof (public_data)) == 0);
	assert_num_eq (ecmqv_out->ulPrivateDataLen, 32);
	assert_num_eq (ecmqv_out->hPrivateData, 0x11);
	assert_num_eq (ecmqv_out->publicKey, 0x22);
	finish_roundtrip (&buffer, ecmqv_out);

	memset (&hkdf, 0, sizeof (hkdf));
	hkdf.bExtract = CK_TRUE;
	hkdf.bExpand = CK_FALSE;
	hkdf.prfHashMechanism = CKM_SHA256;
	hkdf.ulSaltType = CKF_HKDF_SALT_DATA;
	hkdf.pSalt = salt;
	hkdf.ulSaltLen = sizeof (salt);
	hkdf.hSaltKey = 0;
	hkdf.pInfo = info;
	hkdf.ulInfoLen = sizeof (info);

	hkdf_out = roundtrip_mechanism_value (p11_rpc_buffer_add_hkdf_mechanism_value,
					      p11_rpc_buffer_get_hkdf_mechanism_value,
					      &hkdf, sizeof (hkdf), &buffer);
	assert_num_eq (hkdf_out->bExtract, CK_TRUE);
	assert_num_eq (hkdf_out->bExpand, CK_FALSE);
	assert_num_eq (hkdf_out->prfHashMechanism, CKM_SHA256);
	assert_num_eq (hkdf_out->ulSaltType, CKF_HKDF_SALT_DATA);
	assert_num_eq (hkdf_out->ulSaltLen, sizeof (salt));
	assert (memcmp (hkdf_out->pSalt, salt, sizeof (salt)) == 0);
	assert_num_eq (hkdf_out->ulInfoLen, sizeof (info));
	assert (memcmp (hkdf_out->pInfo, info, sizeof (info)) == 0);
	finish_roundtrip (&buffer, hkdf_out);
}

static CK_RV
mock_C_AsyncJoin__check_name (CK_SESSION_HANDLE session,
                              CK_BYTE_PTR function_name,
                              CK_ULONG id,
                              CK_BYTE_PTR data,
                              CK_ULONG data_len)
{
	/* A module treats function_name as a NUL terminated string */
	if (function_name == NULL || strcmp ((char *)function_name, "C_Sign") != 0)
		return CKR_ARGUMENTS_BAD;

	return mock_C_AsyncJoin (session, function_name, id, data, data_len);
}

static void
test_async_function_name (void *module)
{
	CK_FUNCTION_LIST_3_2 module_template;
	CK_FUNCTION_LIST_3_2_PTR rpc_module;
	CK_SESSION_HANDLE session;
	CK_RV rv;

	memcpy (&module_template, module, sizeof (CK_FUNCTION_LIST_3_2));
	module_template.C_AsyncJoin = mock_C_AsyncJoin__check_name;

	rpc_module = (CK_FUNCTION_LIST_3_2_PTR)setup_test_rpc_module (&test_normal_vtable,
	                                                              &module_template, &session);

	/*
	 * The id is serialized right after the function name, so with all
	 * bits set it leaves no zero byte to stop at if the name isn't
	 * terminated on the server side.
	 */
	rv = (rpc_module->C_AsyncJoin) (session, (CK_BYTE_PTR)"C_Sign", (CK_ULONG)-1, NULL, 0);
	assert_num_eq (rv, CKR_OK);

	teardown_mock_module ((CK_FUNCTION_LIST_PTR)rpc_module);
}

static void
test_recursion_limit (void *module)
{
	CK_FUNCTION_LIST_PTR rpc_module;
	CK_SESSION_HANDLE session;
	CK_RV rv;
	CK_BBOOL val;
	CK_ATTRIBUTE attrs[P11_RPC_MAX_RECURSION_DEPTH + 2];
	for (size_t i = 0; i <= P11_RPC_MAX_RECURSION_DEPTH; i++) {
		attrs[i].type = CKA_WRAP_TEMPLATE;
		attrs[i].pValue = &attrs[i + 1];
		attrs[i].ulValueLen = sizeof (CK_ATTRIBUTE);
	}
	attrs[P11_RPC_MAX_RECURSION_DEPTH + 1].type = CKA_ENCRYPT;
	attrs[P11_RPC_MAX_RECURSION_DEPTH + 1].pValue = &val;
	attrs[P11_RPC_MAX_RECURSION_DEPTH + 1].ulValueLen = sizeof (CK_BBOOL);

	rpc_module = setup_test_rpc_module (&test_normal_vtable, module, &session);

	/* Hit recursion limit */
	rv = (rpc_module->C_GetAttributeValue) (session, MOCK_PUBLIC_KEY_PREFIX, attrs, 1);
	assert_num_eq (rv, CKR_DEVICE_ERROR);

	teardown_mock_module (rpc_module);
}

/*
 * A client where CK_ULONG is another size asks for a ulong attribute
 * with its own sizeof (CK_ULONG) as the buffer length.  The server has
 * to give the module a buffer of its own size all the same, and to
 * answer with the length asked for, which is all that a client without
 * p11_rpc_attribute_peer_length() accepts.
 */
static void
test_get_attribute_ulong_peer_size (void *module)
{
	uint32_t peer_lengths[] = { 4, 8 };
	CK_FUNCTION_LIST_PTR rpc_module;
	CK_SESSION_HANDLE session;
	p11_rpc_message msg;
	p11_buffer request;
	p11_buffer response;
	CK_ATTRIBUTE attr;
	CK_ULONG value;
	CK_ULONG rv;
	uint32_t count;
	uint32_t type;
	uint32_t length;
	unsigned char validity;
	size_t offset;
	size_t i;
	bool ret;

	rpc_module = setup_test_rpc_module (&test_normal_vtable, module, &session);

	for (i = 0; i < ELEMS (peer_lengths); i++) {
		p11_buffer_init (&request, 0);
		p11_buffer_init (&response, 0);

		/* The request, as a client would send it, with the length
		 * written by hand since it need not be our own */
		p11_rpc_message_init (&msg, &request, &request);
		ret = p11_rpc_message_prep (&msg, P11_RPC_CALL_C_GetAttributeValue,
		                            P11_RPC_REQUEST);
		assert_num_eq (true, ret);
		p11_rpc_message_write_ulong (&msg, session);
		p11_rpc_message_write_ulong (&msg, MOCK_PUBLIC_KEY_PREFIX);
		msg.signature = NULL;
		p11_rpc_buffer_add_uint32 (&request, 1);
		p11_rpc_buffer_add_uint32 (&request, CKA_CLASS);
		p11_rpc_buffer_add_uint32 (&request, peer_lengths[i]);
		assert (!p11_buffer_failed (&request));
		p11_rpc_message_clear (&msg);

		ret = p11_rpc_server_handle (&base.funcs, &request, &response);
		assert_num_eq (true, ret);

		p11_rpc_message_init (&msg, &response, &response);
		ret = p11_rpc_message_parse (&msg, P11_RPC_RESPONSE);
		assert_num_eq (true, ret);
		msg.signature = NULL;

		ret = p11_rpc_buffer_get_uint32 (&response, &msg.parsed, &count);
		assert_num_eq (true, ret);
		assert_num_eq (1, count);

		offset = msg.parsed;
		ret = p11_rpc_buffer_get_uint32 (&response, &offset, &type) &&
		      p11_rpc_buffer_get_byte (&response, &offset, &validity) &&
		      p11_rpc_buffer_get_uint32 (&response, &offset, &length);
		assert_num_eq (true, ret);
		assert_num_eq (CKA_CLASS, type);
		assert_num_eq (1, validity);
		assert_num_eq (peer_lengths[i], length);

		value = 0;
		attr.type = CKA_CLASS;
		attr.pValue = &value;
		attr.ulValueLen = sizeof (value);
		ret = p11_rpc_buffer_get_attribute (&response, &msg.parsed, &attr);
		assert_num_eq (true, ret);
		assert_num_eq (CKO_PUBLIC_KEY, value);

		ret = p11_rpc_message_read_ulong (&msg, &rv);
		assert_num_eq (true, ret);
		assert_num_eq (CKR_OK, rv);

		p11_rpc_message_clear (&msg);
		p11_buffer_uninit (&request);
		p11_buffer_uninit (&response);
	}

	teardown_mock_module (rpc_module);
}

/*
 * A buffer too small for a CK_ULONG must not come back as CKR_OK, even
 * if its length is one the server takes for another data model's.
 */
static void
test_get_attribute_ulong_short_buffer (void *module)
{
	CK_FUNCTION_LIST_PTR rpc_module;
	CK_SESSION_HANDLE session;
	CK_ATTRIBUTE attr;
	CK_ULONG value;
	CK_RV rv;

	rpc_module = setup_test_rpc_module (&test_normal_vtable, module, &session);

	value = 0;
	attr.type = CKA_CLASS;
	attr.pValue = &value;
	attr.ulValueLen = sizeof (CK_ULONG) / 2;
	rv = (rpc_module->C_GetAttributeValue) (session, MOCK_PUBLIC_KEY_PREFIX, &attr, 1);
	assert_num_eq (CKR_BUFFER_TOO_SMALL, rv);
	assert_num_eq (0, value);

	teardown_mock_module (rpc_module);
}

#ifdef OS_UNIX

static void
test_fork_and_reinitialize (void *module)
{
	CK_FUNCTION_LIST *rpc_module;
	CK_INFO info;
	int status;
	CK_RV rv;
	pid_t pid;
	int i;

	rpc_module = setup_test_rpc_module (&test_normal_vtable,
	                                    module, NULL);

	pid = fork ();
	assert_num_cmp (pid, >=, 0);

	/* The child */
	if (pid == 0) {
		rv = (rpc_module->C_Initialize) (NULL);
		assert_num_eq (CKR_OK, rv);

		for (i = 0; i < 32; i++) {
			rv = (rpc_module->C_GetInfo) (&info);
			assert_num_eq (CKR_OK, rv);
		}

		rv = (rpc_module->C_Finalize) (NULL);
		assert_num_eq (CKR_OK, rv);

		_exit (66);
	}

	for (i = 0; i < 128; i++) {
		rv = (rpc_module->C_GetInfo) (&info);
		assert_num_eq (CKR_OK, rv);
	}

	assert_num_eq (waitpid (pid, &status, 0), pid);
	assert_num_eq (WEXITSTATUS (status), 66);

	teardown_mock_module (rpc_module);
}

#endif /* OS_UNIX */

#include "test-mock.c"

static const CK_VERSION test_version_three = {CRYPTOKI_VERSION_MAJOR, CRYPTOKI_VERSION_MINOR};

static CK_MECHANISM_TYPE mechanisms[] = {
	CKM_MOCK_CAPITALIZE,
	CKM_MOCK_PREFIX,
	CKM_MOCK_GENERATE,
	CKM_MOCK_WRAP,
	CKM_MOCK_DERIVE,
	CKM_MOCK_COUNT,
	CKM_MOCK_ENCAPSULATE,
	0,
};

int
main (int argc,
      char *argv[])
{
	mock_module_init ();
	p11_library_init ();

	/* Override the mechanisms that the RPC mechanism will handle */
	p11_rpc_mechanisms_override_supported = mechanisms;

	p11_testx (test_initialize_fails_on_client, &mock_module_no_slots, "/rpc/initialize-fails-on-client");
	p11_testx (test_initialize_fails_on_server, &mock_module_no_slots, "/rpc/initialize-fails-on-server");
	p11_testx (test_initialize, &mock_module_no_slots, "/rpc/initialize");
	p11_testx (test_not_initialized, &mock_module_no_slots, "/rpc/not-initialized");
	p11_testx (test_transport_fails, &mock_module_no_slots, "/rpc/transport-fails");
	p11_testx (test_transport_bad_parse, &mock_module_no_slots, "/rpc/transport-bad-parse");
	p11_testx (test_transport_short_error, &mock_module_no_slots, "/rpc/transport-short-error");
	p11_testx (test_transport_invalid_error, &mock_module_no_slots, "/rpc/transport-invalid-error");
	p11_testx (test_transport_wrong_response, &mock_module_no_slots, "/rpc/transport-wrong-response");
	p11_testx (test_transport_bad_contents, &mock_module_no_slots, "/rpc/transport-bad-contents");
	p11_testx (test_get_info_stand_in, &mock_module_no_slots, "/rpc/get-info-stand-in");
	p11_testx (test_get_slot_list_no_device, &mock_module_no_slots, "/rpc/get-slot-list-no-device");
	p11_testx (test_simultaneous_functions, &mock_module_no_slots, "/rpc/simultaneous-functions");
	p11_testx (test_mechanism_unsupported, &mock_module, "/rpc/mechanism-unsupported");
	p11_test (test_mechanism_value_flat, "/rpc/mechanism-value-flat");
	p11_test (test_mechanism_value_byte_arrays, "/rpc/mechanism-value-byte-arrays");

#ifdef OS_UNIX
	p11_testx (test_fork_and_reinitialize, &mock_module_no_slots, "/rpc/fork-and-reinitialize");
#endif

	/* PKCS #11 3.0 tests */
	p11_testx (test_initialize_fails_on_client, &mock_module_v3_no_slots, "/rpc3/initialize-fails-on-client");
	p11_testx (test_initialize_fails_on_server, &mock_module_v3_no_slots, "/rpc3/initialize-fails-on-server");
	p11_testx (test_initialize, &mock_module_v3_no_slots, "/rpc3/initialize");
	p11_testx (test_not_initialized, &mock_module_v3_no_slots, "/rpc3/not-initialized");
	p11_testx (test_transport_fails, &mock_module_v3_no_slots, "/rpc3/transport-fails");
	p11_testx (test_transport_bad_parse, &mock_module_v3_no_slots, "/rpc3/transport-bad-parse");
	p11_testx (test_transport_short_error, &mock_module_v3_no_slots, "/rpc3/transport-short-error");
	p11_testx (test_transport_invalid_error, &mock_module_v3_no_slots, "/rpc3/transport-invalid-error");
	p11_testx (test_transport_wrong_response, &mock_module_v3_no_slots, "/rpc3/transport-wrong-response");
	p11_testx (test_transport_bad_contents, &mock_module_v3_no_slots, "/rpc3/transport-bad-contents");
	p11_testx (test_get_info_stand_in, &mock_module_v3_no_slots, "/rpc3/get-info-stand-in");
	p11_testx (test_get_slot_list_no_device, &mock_module_v3_no_slots, "/rpc3/get-slot-list-no-device");
	p11_testx (test_simultaneous_functions, &mock_module_v3_no_slots, "/rpc3/simultaneous-functions");
	p11_testx (test_mechanism_unsupported, &mock_module_v3, "/rpc3/mechanism-unsupported");
	p11_testx (test_recursion_limit, &mock_module_v3, "/rpc3/recursion-limit");
	p11_testx (test_get_attribute_ulong_peer_size, &mock_module_v3, "/rpc3/get-attribute-ulong-peer-size");
	p11_testx (test_get_attribute_ulong_short_buffer, &mock_module_v3, "/rpc3/get-attribute-ulong-short-buffer");
	p11_testx (test_async_function_name, &mock_module_v3, "/rpc3/async-function-name");

#ifdef OS_UNIX
	p11_testx (test_fork_and_reinitialize, &mock_module_v3_no_slots, "/rpc3/fork-and-reinitialize");
#endif

	test_mock_add_tests ("/rpc3", &test_version_three);

	return  p11_test_run (argc, argv);
}

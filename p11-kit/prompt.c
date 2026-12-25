/*
 * Copyright (c) 2026, Red Hat Inc.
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
 *
 * CONTRIBUTORS
 *  Daiki Ueno
 */

#include "config.h"

#include "attrs.h"
#include "buffer.h"
#include "constants.h"
#define P11_DEBUG_FLAG P11_DEBUG_LIB
#include "debug.h"
#include "prompt.h"
#include "iter.h"
#include "message.h"
#include "p11-kit.h"
#include "virtual.h"
#include "pin.h"

#include <sys/types.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <errno.h>

#ifdef ENABLE_NLS
#include <libintl.h>
#define _(x) dgettext(PACKAGE_NAME, x)
#else
#define _(x) (x)
#endif

typedef struct {
	p11_virtual virt;
	CK_X_FUNCTION_LIST *lower;
	p11_destroyer destroyer;
	char *pin_source;
} PromptData;

static P11KitPin *
request_pin (const PromptData *prompt,
	     const CK_TOKEN_INFO_PTR token_info,
	     CK_USER_TYPE user_type)
{
	P11KitPin *pin;
	char *pin_description;
	P11KitPinFlags flags;

	if (asprintf (&pin_description,
		      _("PIN for %.*s"),
		      (int) p11_kit_space_strlen (token_info->label,
						  sizeof (token_info->label)),
		      token_info->label) < 0) {
		return NULL;
	}

	switch (user_type) {
	case CKU_SO:
		flags = P11_KIT_PIN_FLAGS_SO_LOGIN;
		break;
	case CKU_USER:
		flags = P11_KIT_PIN_FLAGS_USER_LOGIN;
		break;
	case CKU_CONTEXT_SPECIFIC:
		flags = P11_KIT_PIN_FLAGS_CONTEXT_LOGIN;
		break;
	default:
		return_val_if_reached (NULL);
	}

	pin = p11_kit_pin_request (prompt->pin_source,
				   NULL,
				   pin_description,
				   flags);
	free (pin_description);
	return pin;
}

static CK_RV
prompt_C_GetTokenInfo (CK_X_FUNCTION_LIST *self,
                        CK_SLOT_ID slotID, CK_TOKEN_INFO_PTR pInfo)
{
	PromptData *prompt = (PromptData *)self;
	CK_RV rv;

	rv = prompt->lower->C_GetTokenInfo (prompt->lower, slotID, pInfo);
	if (rv == CKR_OK)
		pInfo->flags |= CKF_PROTECTED_AUTHENTICATION_PATH;
	return rv;
}

static CK_RV
prompt_C_Login (CK_X_FUNCTION_LIST *self,
                 CK_SESSION_HANDLE session, CK_USER_TYPE user_type,
                 CK_UTF8CHAR_PTR client_pin, CK_ULONG client_pin_len)
{
	PromptData *prompt = (PromptData *)self;
	CK_SESSION_INFO session_info;
	CK_TOKEN_INFO token_info;
	P11KitPin *pin;
	CK_RV rv;

	p11_debug ("prompt_C_Login");

	/* Client supplied a PIN: pass through */
	if (client_pin != NULL)
		return prompt->lower->C_Login (prompt->lower,
		                                session, user_type,
		                                client_pin, client_pin_len);

	/* Resolve the real slot for this session */
	rv = prompt->lower->C_GetSessionInfo (prompt->lower,
	                                       session, &session_info);
	if (rv != CKR_OK)
		return prompt->lower->C_Login (prompt->lower,
		                                session, user_type,
		                                NULL, 0);

	/* Original (unamended) token info from the real module */
	rv = prompt->lower->C_GetTokenInfo (prompt->lower,
	                                     session_info.slotID,
	                                     &token_info);
	if (rv != CKR_OK)
		return prompt->lower->C_Login (prompt->lower,
		                                session, user_type,
		                                NULL, 0);

	/* Genuine protected authentication path (e.g. PIN pad):
	   let the module handle the NULL login itself */
	if (token_info.flags & CKF_PROTECTED_AUTHENTICATION_PATH)
		return prompt->lower->C_Login (prompt->lower,
		                                session, user_type,
		                                NULL, 0);

	/* Prompt the user through the external program */
	pin = request_pin (prompt, &token_info, user_type);
	if (pin == NULL)
		return CKR_FUNCTION_FAILED;

	rv = prompt->lower->C_Login (prompt->lower, session, user_type,
	                              (unsigned char *) p11_kit_pin_get_value (pin, NULL),
				      p11_kit_pin_get_length (pin));
	p11_kit_pin_unref (pin);

	return rv;
}

p11_virtual *
p11_prompt_subclass (p11_virtual *lower,
		     const char *pin_source,
		     p11_destroyer destroyer)
{
	PromptData *prompt;
	CK_X_FUNCTION_LIST functions;

	prompt = calloc (1, sizeof (PromptData));
	return_val_if_fail (prompt != NULL, NULL);

	memcpy (&functions, &p11_virtual_stack, sizeof (CK_X_FUNCTION_LIST));
	functions.C_GetTokenInfo = prompt_C_GetTokenInfo;
	functions.C_Login = prompt_C_Login;

	p11_virtual_init (&prompt->virt, &functions, lower, destroyer);
	prompt->lower = &lower->funcs;
	prompt->pin_source = strdup (pin_source);
	if (prompt->pin_source == NULL) {
		free (prompt);
		return NULL;
	}
	return &prompt->virt;
}

void
p11_prompt_release (void *data)
{
	PromptData *prompt = (PromptData *)data;

	return_if_fail (data != NULL);
	p11_virtual_uninit (&prompt->virt);
	free (prompt->pin_source);
	free (prompt);
}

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

#include "ct.h"
#include "debug.h"
#include <string.h>

#define CT_TIMESTAMP_SIZE (32 + 8)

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

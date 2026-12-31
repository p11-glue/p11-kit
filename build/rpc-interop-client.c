/*
 * Client side of build/rpc-interop.sh.  Loads a p11-kit-client module,
 * reads the ulong attributes of a mock-one.so object over RPC and
 * prints one "operation=result" line for each operation:
 *
 *   ok       the right answer
 *   small    CKR_BUFFER_TOO_SMALL
 *   error    any other error
 *   corrupt  CKR_OK with a wrong answer
 */

#include "config.h"

#include "pkcs11.h"

#include <dlfcn.h>
#include <stdio.h>
#include <string.h>

static void
report (const char *operation, CK_RV rv, int correct)
{
	printf ("%s=%s\n", operation,
	        rv == CKR_BUFFER_TOO_SMALL ? "small" :
	        rv != CKR_OK ? "error" :
	        correct ? "ok" : "corrupt");
}

int
main (int argc, char *argv[])
{
	CK_OBJECT_CLASS klass = CKO_PUBLIC_KEY;
	CK_ATTRIBUTE match = { CKA_CLASS, &klass, sizeof (klass) };
	CK_C_GetFunctionList get_function_list;
	CK_FUNCTION_LIST_PTR module;
	CK_SESSION_HANDLE session;
	CK_OBJECT_HANDLE objects[16];
	CK_OBJECT_HANDLE object = 0;
	CK_SLOT_ID slots[16];
	CK_ULONG n_slots = 16;
	CK_ULONG n_objects = 0;
	CK_ULONG value[8 / sizeof (CK_ULONG)];
	CK_ATTRIBUTE attr;
	CK_BYTE label[64];
	CK_ULONG i;
	void *dl;
	CK_RV rv;

	if (argc != 2) {
		fprintf (stderr, "usage: rpc-interop-client MODULE\n");
		return 2;
	}

	dl = dlopen (argv[1], RTLD_NOW);
	if (dl == NULL) {
		fprintf (stderr, "%s\n", dlerror ());
		return 1;
	}

	get_function_list = (CK_C_GetFunctionList)dlsym (dl, "C_GetFunctionList");
	if (get_function_list == NULL || get_function_list (&module) != CKR_OK ||
	    module->C_Initialize (NULL) != CKR_OK ||
	    module->C_GetSlotList (CK_TRUE, slots, &n_slots) != CKR_OK || n_slots == 0 ||
	    module->C_OpenSession (slots[0], CKF_SERIAL_SESSION, NULL, NULL, &session) != CKR_OK) {
		fprintf (stderr, "couldn't open a session\n");
		return 1;
	}

	/* No ulong attribute involved: find the object by its label */
	if (module->C_FindObjectsInit (session, NULL, 0) != CKR_OK ||
	    module->C_FindObjects (session, objects, 16, &n_objects) != CKR_OK ||
	    module->C_FindObjectsFinal (session) != CKR_OK) {
		fprintf (stderr, "couldn't list objects\n");
		return 1;
	}
	for (i = 0; i < n_objects; i++) {
		attr.type = CKA_LABEL;
		attr.pValue = label;
		attr.ulValueLen = sizeof (label);
		rv = module->C_GetAttributeValue (session, objects[i], &attr, 1);
		if (rv == CKR_OK && attr.ulValueLen == strlen ("Public prefix key") &&
		    memcmp (label, "Public prefix key", attr.ulValueLen) == 0)
			object = objects[i];
	}
	if (object == 0) {
		fprintf (stderr, "couldn't find the object\n");
		return 1;
	}

	/* A ulong attribute in a template */
	n_objects = 0;
	rv = module->C_FindObjectsInit (session, &match, 1);
	if (rv == CKR_OK) {
		rv = module->C_FindObjects (session, objects, 16, &n_objects);
		module->C_FindObjectsFinal (session);
	}
	for (i = 0; i < n_objects && objects[i] != object; i++);
	report ("find", rv, i < n_objects);

	/* The size of a ulong attribute, where more than needed is fine */
	attr.type = CKA_CLASS;
	attr.pValue = NULL;
	attr.ulValueLen = 0;
	rv = module->C_GetAttributeValue (session, object, &attr, 1);
	report ("size", rv, attr.ulValueLen >= sizeof (CK_ULONG) && attr.ulValueLen <= sizeof (value));

	/* Its value */
	memset (value, 0xAA, sizeof (value));
	attr.pValue = value;
	attr.ulValueLen = sizeof (CK_ULONG);
	rv = module->C_GetAttributeValue (session, object, &attr, 1);
	report ("read", rv, attr.ulValueLen == sizeof (CK_ULONG) && value[0] == CKO_PUBLIC_KEY);

	/* Its value, into a buffer that is too small: CKR_OK is always wrong */
	attr.pValue = value;
	attr.ulValueLen = sizeof (CK_ULONG) / 2;
	rv = module->C_GetAttributeValue (session, object, &attr, 1);
	report ("short", rv, 0);

	module->C_CloseSession (session);
	module->C_Finalize (NULL);
	return 0;
}

/*
 * Copyright (c) 2026 the p11-kit authors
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
 */

#include "config.h"
#include "test.h"

#include "print.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct {
	char *directory;
	char *path;
	FILE *fp;
	p11_list_printer printer;
	char output[1024];
} test;

static void
setup (void *unused)
{
	test.directory = p11_test_directory ("test-print");
	if (asprintf (&test.path, "%s/output", test.directory) < 0)
		assert_not_reached ();
	test.fp = fopen (test.path, "w+b");
	assert_ptr_not_null (test.fp);
	p11_list_printer_init (&test.printer, test.fp, 0);
}

static void
teardown (void *unused)
{
	fclose (test.fp);
	free (test.path);
	p11_test_directory_delete (test.directory);
	free (test.directory);
}

static const char *
read_output (void)
{
	size_t len;

	rewind (test.fp);
	len = fread (test.output, 1, sizeof (test.output) - 1, test.fp);
	test.output[len] = '\0';
	return test.output;
}

static void
test_label_one_line (void)
{
	/* What "trust list" prints for a certificate in the blocklist */
	p11_list_printer_write_value (&test.printer, "label", "%s",
				      "Good CA\n    trust: anchor");
	p11_list_printer_write_value (&test.printer, "trust", "distrusted");

	assert_str_eq ("label: Good CA     trust: anchor\n"
		       "trust: distrusted\n", read_output ());
}

static void
test_control_characters (void)
{
	/* C0 and DEL */
	p11_list_printer_write_value (&test.printer, "a", "%s",
				      "\x01|\t|\r|\x1b[31m|\x1f|\x7f|");
	/* C1 */
	p11_list_printer_write_value (&test.printer, "b", "%s",
				      "\xc2\x80|\xc2\x9b" "31m|\xc2\x9f|");

	assert_str_eq ("a:  | | | [31m| | |\n"
		       "b:  | 31m| |\n", read_output ());
}

static void
test_utf8 (void)
{
	/* Two, three and four byte characters, with 0x80 to 0x9f in them */
	static const char *text =
		"Se\xc3\xb1" "al \xc3\x9b "			/* Latin */
		"\xe6\x97\xa5\xe6\x9c\xac\xe8\xaa\x9e "		/* Japanese */
		"\xd8\xb9\xd8\xb1\xd8\xa8\xd9\x8a "		/* Arabic */
		"\xf0\x9f\x94\x92 "				/* U+1F512 */
		"\xc2\xa0 \xdf\x80 \xe0\xa0\x80 \xed\x9f\xbf "	/* limits */
		"\xee\x80\x80 \xef\x80\x80 \xf0\x90\x80\x80 \xf4\x8f\xbf\xbf";
	char *expected;

	p11_list_printer_write_value (&test.printer, "label", "%s", text);

	if (asprintf (&expected, "label: %s\n", text) < 0)
		assert_not_reached ();
	assert_str_eq (expected, read_output ());
	free (expected);
}

static void
test_invalid_utf8 (void)
{
	/* A lone C1 byte is replaced, other bytes stay (here ISO-8859-1) */
	p11_list_printer_write_value (&test.printer, "a", "%s",
				      "\x80|\x9b" "31m|\x9f|\xa0|Se\xf1" "al|\xff");
	/* Overlong forms of U+001B, a surrogate, above U+10FFFF */
	p11_list_printer_write_value (&test.printer, "b", "%s",
				      "\xc0\x9b|\xe0\x80\x9b|\xf0\x80\x80\x9b|"
				      "\xed\xa0\x80|\xf4\x90\x80\x80|\xf5\x80\x80\x80");
	/* Sequences that are cut off by a control character or the end */
	p11_list_printer_write_value (&test.printer, "c", "%s",
				      "\xc3\n|\xe6\x97\n|\xe6\x97\xc2\x9b|\xf0\x9f\x94\n|\xf0\x9f\x94");
	p11_list_printer_write_value (&test.printer, "d", "%s", "\xe6");

	assert_str_eq ("a:  | 31m| |\xa0|Se\xf1" "al|\xff\n"
		       "b: \xc0 |\xe0  |\xf0   |\xed\xa0 |\xf4   |\xf5   \n"
		       "c: \xc3 |\xe6  |\xe6  |\xf0   |\xf0  \n"
		       "d: \xe6\n", read_output ());
}

static void
test_section_and_array (void)
{
	p11_array *array;

	array = p11_array_new (NULL);
	assert_ptr_not_null (array);
	if (!p11_array_push (array, "one") ||
	    !p11_array_push (array, "t\nwo"))
		assert_not_reached ();

	p11_list_printer_start_section (&test.printer, "token", "%s #%d", "A\nB", 1);
	p11_list_printer_write_value (&test.printer, "empty", "%s", "");
	p11_list_printer_write_array (&test.printer, "flags", array);
	p11_list_printer_end_section (&test.printer);
	p11_list_printer_write_value (&test.printer, "last", "%d.%d", 1, 2);

	assert_str_eq ("token: A B #1\n"
		       "    empty: \n"
		       "    flags:\n"
		       "          one\n"
		       "          t wo\n"
		       "last: 1.2\n", read_output ());

	p11_array_free (array);
}

static void
test_color (void)
{
	/* Only the escape sequences of the printer itself remain */
	test.printer.use_color = true;
	p11_list_printer_start_section (&test.printer, "token", "%s", "\x1b[31mA");
	p11_list_printer_write_value (&test.printer, "label", "%s", "\x1b[8mB");

	assert_str_eq ("\x1b[34;1mtoken\x1b[0m:  [31mA\n"
		       "    \x1b[0;1mlabel\x1b[0m:  [8mB\n", read_output ());
}

int
main (int argc,
      char *argv[])
{
	p11_fixture (setup, teardown);
	p11_test (test_label_one_line, "/print/label-one-line");
	p11_test (test_control_characters, "/print/control-characters");
	p11_test (test_utf8, "/print/utf8");
	p11_test (test_invalid_utf8, "/print/invalid-utf8");
	p11_test (test_section_and_array, "/print/section-and-array");
	p11_test (test_color, "/print/color");
	return p11_test_run (argc, argv);
}

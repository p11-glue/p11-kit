#!/bin/sh

test "${abs_top_builddir+set}" = set || {
	echo "set abs_top_builddir" 1>&2
	exit 1
}

. "$abs_top_builddir/common/test-init.sh"

check_version() {
	prog="$1"
	name="$2"

	output=$("$abs_top_builddir/$prog" --version) ||
		assert_fail "$name --version failed"

	case "$output" in
	"$name "[0-9]*.[0-9]*.[0-9]*)
		;;
	*)
		assert_fail "unexpected $name --version output: $output"
		;;
	esac
}

test_p11_kit_version() {
	check_version p11-kit/p11-kit p11-kit
}

test_trust_version() {
	# The trust tool is not built without libtasn1
	# (e.g. the "no-asn1" CI jobs).
	test -x "$abs_top_builddir/trust/trust" || {
		skip "trust tool not built"
		return
	}
	check_version trust/trust trust
}

test_version_before_command() {
	# A global --version before a command prints the version
	# instead of running the command.
	output=$("$abs_top_builddir/p11-kit/p11-kit" --version list-modules) ||
		assert_fail "--version before a command failed"

	case "$output" in
	"p11-kit "[0-9]*.[0-9]*.[0-9]*)
		;;
	*)
		assert_fail "unexpected --version output: $output"
		;;
	esac
}

test_help_mentions_version() {
	"$abs_top_builddir/p11-kit/p11-kit" --help | grep -q -- --version ||
		assert_fail "--help does not mention --version"
}

run test_p11_kit_version test_trust_version \
	test_version_before_command test_help_mentions_version

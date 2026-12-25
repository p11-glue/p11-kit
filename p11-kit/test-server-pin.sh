#!/bin/sh
#
# Test for server-side PIN prompting:
#
# - p11-kit server is started with a token URI carrying a 'pin-source'
#   query attribute, so the server registers a PIN callback and reads
#   the PIN from the given file
#
# - the server amends the token with CKF_PROTECTED_AUTHENTICATION_PATH,
#   so the client (p11-kit list-objects through p11-kit-client.so) logs
#   in without supplying any PIN over the wire
#
# - upon receiving C_Login with a NULL PIN, the server prompts the PIN
#   through the callback and passes it to the underlying module
#   (mock-fourteen.so), making private objects visible to the client

test "${abs_top_builddir+set}" = set || {
	echo "set abs_top_builddir" 1>&2
	exit 1
}

test "${abs_top_srcdir+set}" = set || {
	echo "set abs_top_srcdir" 1>&2
	exit 1
}

. "$abs_top_builddir/common/test-init.sh"

start_forwarding() {
	p11-kit server --sh --name $PWD/pkcs11.sock \
		--provider "$P11_SERVER_PROVIDER" "$P11_SERVER_TOKEN" > server.env 2> server.err
	if test $? -ne 0; then
		sed 's/^/# /' server.err
		assert_fail "unable to start p11-kit server"
	fi
	. ./server.env

	if test -z "${P11_KIT_SERVER_ADDRESS-}"; then
		assert_fail "P11_KIT_SERVER_ADDRESS not set after server start"
	fi
	FORWARDING_PID="$P11_KIT_SERVER_PID"
}

stop_forwarding() {
	if test "${FORWARDING_PID+set}" = "set"; then
		kill "$FORWARDING_PID" 2>/dev/null || true
		wait "$FORWARDING_PID" 2>/dev/null || true
		unset FORWARDING_PID
		unset P11_KIT_SERVER_ADDRESS
		unset P11_KIT_SERVER_PID
	fi
}

setup() {
	testdir=$PWD/test-server-pin-$$
	test -d "$testdir" || mkdir "$testdir"
	cd "$testdir" || exit 1

	# Find the mock-fourteen module, whose user PIN is "booo"
	P11_SERVER_PROVIDER="$P11_MODULE_PATH"/mock-fourteen.so

	# Write the PIN file read by the server-side PIN callback; it must
	# contain exactly "booo" without a trailing newline
	printf '%s' booo > pin.txt

	# Serve the mock-fourteen token; the PIN is prompted on the server
	# side through the file given in the 'pin-source' URI attribute
	P11_SERVER_TOKEN="pkcs11:?pin-source=pin.txt"

	P11_CLIENT_MODULE="$P11_MODULE_PATH"/p11-kit-client.so

	# To pick the right p11-kit-remove executable spawned as a
	# subprocess of p11-kit-server
	export P11_KIT_PRIVATEDIR="$abs_top_builddir/"p11-kit
}

test_list_private_with_pin_file() {
	start_forwarding || return

	# The client does not know the PIN: it just logs in (with a NULL
	# PIN, as the token advertises CKF_PROTECTED_AUTHENTICATION_PATH)
	# and the server supplies the PIN from pin.txt.  If the server-side
	# prompting works, private objects become visible through the
	# client module.
	if ! "$abs_top_builddir"/p11-kit/p11-kit-testable list-objects --login --provider "$P11_CLIENT_MODULE" \
	     "pkcs11:type=private" > list.out 2> list.err; then
		sed 's/^/# /' list.err
		assert_fail "unable to list private objects through p11-kit-client.so"
	fi
	assert_contains list.out "class: private-key"
	assert_contains list.out "label: Private Capitalize Key"
	assert_contains list.out "label: Private prefix key"

	stop_forwarding
}

run test_list_private_with_pin_file

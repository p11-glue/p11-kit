#!/bin/sh

test "${abs_top_builddir+set}" = set || {
	echo "set abs_top_builddir" 1>&2
	exit 1
}

. "$abs_top_builddir/common/test-init.sh"

setup() {
	testdir=$PWD/test-export-chain-$$
	test -d "$testdir" || mkdir "$testdir"
	cd "$testdir" || exit 1
	# The mock module with the certificate chain is not part of the
	# configured fixtures; load it explicitly so that it does not
	# affect the object listings of other tests.
	provider="$abs_top_builddir/p11-kit/mock-fifteen.so"
}

teardown() {
	rm -rf "$testdir"
}

# export-object --chain prints the leaf, intermediate and root
# certificates as concatenated PEM blocks, in that order.
test_export_chain() {
	cat > chain.exp <<EOF
-----BEGIN CERTIFICATE-----
MIIBKzCB0wIUFBnuN3IZVQG92viW7tmoLMcmNzowCgYIKoZIzj0EAwIwHTEbMBkG
A1UEAwwSQ2hhaW4gSW50ZXJtZWRpYXRlMB4XDTI2MTIxNzE1MTc1OFoXDTM2MTIx
NDE1MTc1OFowFTETMBEGA1UEAwwKQ2hhaW4gTGVhZjBZMBMGByqGSM49AgEGCCqG
SM49AwEHA0IABCnSfrQdtaVLYurmd200Q24Cp78TghKv78K8NxGAjmWOfm9wJZBC
2w4ToijofBlK94/daF/xxbuSBZWCps3SnfEwCgYIKoZIzj0EAwIDRwAwRAIgfHg3
UIGczhC02y4f9JKhTKMI6WabyKaE/fKGLNtV1f0CIHktIn8UJg/QEEZS8oTEYzAH
6z2NswwB0vWiI+57uOsv
-----END CERTIFICATE-----
-----BEGIN CERTIFICATE-----
MIIBiTCCATCgAwIBAgIUIXDBgkunuvi5Pu7L31UEyvrHePwwCgYIKoZIzj0EAwIw
FTETMBEGA1UEAwwKQ2hhaW4gUm9vdDAeFw0yNjEyMTcxNTE3NThaFw0zNjEyMTQx
NTE3NThaMB0xGzAZBgNVBAMMEkNoYWluIEludGVybWVkaWF0ZTBZMBMGByqGSM49
AgEGCCqGSM49AwEHA0IABLYbh22l5BcabV6770RgHKMp9eugco/rnS720vNBLmbZ
MTsUWQGKvCg5SemTpzP1VXiuJR8qYeV4N9Ti0kyh6rmjVjBUMBIGA1UdEwEB/wQI
MAYBAf8CAQAwHQYDVR0OBBYEFDq6Xs5ivVLkMJSF3XdSaQjP0u5KMB8GA1UdIwQY
MBaAFMVvqfUwE2l3R4cAPL/e7XFXBry9MAoGCCqGSM49BAMCA0cAMEQCIHDT2D0w
nIi/GcUIZ/2dTP/0TSw57pAaJ/jqKoeCITbFAiAfPyWUqy07FQFqstsbnT4YMklM
5M8STNTUgwTyRlWfqw==
-----END CERTIFICATE-----
-----BEGIN CERTIFICATE-----
MIIBXjCCAQSgAwIBAgIUbtwQ98Jm0NBW3hFSMkFZW3Ba638wCgYIKoZIzj0EAwIw
FTETMBEGA1UEAwwKQ2hhaW4gUm9vdDAeFw0yNjEyMTcxNTE3NThaFw0zNjEyMTQx
NTE3NThaMBUxEzARBgNVBAMMCkNoYWluIFJvb3QwWTATBgcqhkjOPQIBBggqhkjO
PQMBBwNCAASIQdlA7uSlSBJe5ZQ894skhqwdsb3vIH13/BG+m9Jk1wPYF/nnoECl
mmxZIcClPEwGMy3FRwfJnX1h1AWSlA4mozIwMDAPBgNVHRMBAf8EBTADAQH/MB0G
A1UdDgQWBBTFb6n1MBNpd0eHADy/3u1xVwa8vTAKBggqhkjOPQQDAgNIADBFAiEA
wyKpaAgpRXk5oc1Fi6aVJwTPd07e0WjH8HIQG8RWR3QCIBuQX6bz7n5yecpGNgrp
hWHvRvwITsm5QHWe2d85kFav
-----END CERTIFICATE-----
EOF

	if ! "$abs_top_builddir"/p11-kit/p11-kit-testable export-object -q --chain \
		--provider="$provider" \
		"pkcs11:object=CHAIN%20LEAF;type=cert" > chain.out; then
		assert_fail "unable to run: p11-kit export-object --chain"
	fi

	: ${DIFF=diff}
	if ! ${DIFF} chain.exp chain.out > chain.diff; then
		sed 's/^/# /' chain.diff
		assert_fail "output contains incorrect result"
	fi
}

# Without --chain only the matched certificate is printed.
test_export_without_chain() {
	cat > chain.exp <<EOF
-----BEGIN CERTIFICATE-----
MIIBKzCB0wIUFBnuN3IZVQG92viW7tmoLMcmNzowCgYIKoZIzj0EAwIwHTEbMBkG
A1UEAwwSQ2hhaW4gSW50ZXJtZWRpYXRlMB4XDTI2MTIxNzE1MTc1OFoXDTM2MTIx
NDE1MTc1OFowFTETMBEGA1UEAwwKQ2hhaW4gTGVhZjBZMBMGByqGSM49AgEGCCqG
SM49AwEHA0IABCnSfrQdtaVLYurmd200Q24Cp78TghKv78K8NxGAjmWOfm9wJZBC
2w4ToijofBlK94/daF/xxbuSBZWCps3SnfEwCgYIKoZIzj0EAwIDRwAwRAIgfHg3
UIGczhC02y4f9JKhTKMI6WabyKaE/fKGLNtV1f0CIHktIn8UJg/QEEZS8oTEYzAH
6z2NswwB0vWiI+57uOsv
-----END CERTIFICATE-----
EOF

	if ! "$abs_top_builddir"/p11-kit/p11-kit-testable export-object -q \
		--provider="$provider" \
		"pkcs11:object=CHAIN%20LEAF;type=cert" > chain.out; then
		assert_fail "unable to run: p11-kit export-object"
	fi

	: ${DIFF=diff}
	if ! ${DIFF} chain.exp chain.out > chain.diff; then
		sed 's/^/# /' chain.diff
		assert_fail "output contains incorrect result"
	fi
}

# A self-signed certificate is its own chain.
test_export_chain_self_signed() {
	cat > chain.exp <<EOF
-----BEGIN CERTIFICATE-----
MIIBXjCCAQSgAwIBAgIUbtwQ98Jm0NBW3hFSMkFZW3Ba638wCgYIKoZIzj0EAwIw
FTETMBEGA1UEAwwKQ2hhaW4gUm9vdDAeFw0yNjEyMTcxNTE3NThaFw0zNjEyMTQx
NTE3NThaMBUxEzARBgNVBAMMCkNoYWluIFJvb3QwWTATBgcqhkjOPQIBBggqhkjO
PQMBBwNCAASIQdlA7uSlSBJe5ZQ894skhqwdsb3vIH13/BG+m9Jk1wPYF/nnoECl
mmxZIcClPEwGMy3FRwfJnX1h1AWSlA4mozIwMDAPBgNVHRMBAf8EBTADAQH/MB0G
A1UdDgQWBBTFb6n1MBNpd0eHADy/3u1xVwa8vTAKBggqhkjOPQQDAgNIADBFAiEA
wyKpaAgpRXk5oc1Fi6aVJwTPd07e0WjH8HIQG8RWR3QCIBuQX6bz7n5yecpGNgrp
hWHvRvwITsm5QHWe2d85kFav
-----END CERTIFICATE-----
EOF

	if ! "$abs_top_builddir"/p11-kit/p11-kit-testable export-object -q --chain \
		--provider="$provider" \
		"pkcs11:object=CHAIN%20ROOT;type=cert" > chain.out; then
		assert_fail "unable to run: p11-kit export-object --chain"
	fi

	: ${DIFF=diff}
	if ! ${DIFF} chain.exp chain.out > chain.diff; then
		sed 's/^/# /' chain.diff
		assert_fail "output contains incorrect result"
	fi
}

# When several certificates share the issuer subject, the trusted
# one is preferred over the first match.
test_export_chain_duplicate_issuer() {
	cat > chain.exp <<EOF
-----BEGIN CERTIFICATE-----
MIIBHTCBxQIUMmD5kNf36XQyYQGyVtk5tY7ISU8wCgYIKoZIzj0EAwIwETEPMA0G
A1UEAwwGRHVwIENBMB4XDTI2MTIxNzE1MTgwOFoXDTM2MTIxNDE1MTgwOFowEzER
MA8GA1UEAwwIRHVwIExlYWYwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAASE+f3e
XDf0PMUvQ+o96QDwHy11+AQkJxp5QH3Fx6ozz/46e8Pf2pg+Knxbfuw6x78wZAN/
6WKLtJ2a1YWiP3F5MAoGCCqGSM49BAMCA0cAMEQCICa8VA6JTnOeJTt1cZjsRIym
F8e5Yy+5ctZWnNm0VLYiAiAoxX0QJwURjZYkwR2VqmH/GrTISLvR/kAMcwIpaVkx
wg==
-----END CERTIFICATE-----
-----BEGIN CERTIFICATE-----
MIIBVDCB/KADAgECAhQU0CYHisYV/Gm4ojXmdAlx2V1o2TAKBggqhkjOPQQDAjAR
MQ8wDQYDVQQDDAZEdXAgQ0EwHhcNMjYxMjE3MTUxODA4WhcNMzYxMjE0MTUxODA4
WjARMQ8wDQYDVQQDDAZEdXAgQ0EwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAATV
m800LvjanSKN4rHomXRm3bQt0eO/oTCKGFZOAqT+bH/BMmCcruqpi7sP9gYHBawK
cFDw09hMebR/eB2BXWeyozIwMDAPBgNVHRMBAf8EBTADAQH/MB0GA1UdDgQWBBQl
yEjSMdnd3sSnL65LdZ8gKD3B1TAKBggqhkjOPQQDAgNHADBEAiANHw5l2mRjSTWS
rWZo/YKA4HrDU6b2sdzC4udIBlNyEAIgLlkfALpJE3zrdH8YEhWCqPnqu73fzxhr
zt9L31TKh14=
-----END CERTIFICATE-----
EOF

	if ! "$abs_top_builddir"/p11-kit/p11-kit-testable export-object -q --chain \
		--provider="$provider" \
		"pkcs11:object=DUP%20LEAF;type=cert" > chain.out; then
		assert_fail "unable to run: p11-kit export-object --chain"
	fi

	: ${DIFF=diff}
	if ! ${DIFF} chain.exp chain.out > chain.diff; then
		sed 's/^/# /' chain.diff
		assert_fail "output contains incorrect result"
	fi
}

# If the issuer certificate is not on the token, the partial chain
# is printed but the command fails.
test_export_chain_missing_issuer() {
	cat > chain.exp <<EOF
-----BEGIN CERTIFICATE-----
MIIBJTCBzAIUSsAHR9Wbbc43C5DuzW3qmCMaQXQwCgYIKoZIzj0EAwIwFDESMBAG
A1UEAwwJQWJzZW50IENBMB4XDTI2MTIxNzE1MTc1OFoXDTM2MTIxNDE1MTc1OFow
FzEVMBMGA1UEAwwMQ2hhaW4gT3JwaGFuMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcD
QgAEXrjVu5Cpxizz/sOfltSnvj10/JzVAsF2aVWT5cuVpqskHSn5nzOR6uGF9wFO
x/QoTpiRhnEta7ElJe5IVH6QMjAKBggqhkjOPQQDAgNIADBFAiBmburb3aSSujm9
Ve9eDlMl4Q79Xw4hKLtqX5PPcsuakgIhAPhpfQ6QBoNXSAvi51JYO/cOJgZ/pXs3
CVEgB9PG7/zn
-----END CERTIFICATE-----
EOF

	if "$abs_top_builddir"/p11-kit/p11-kit-testable export-object --chain \
		--provider="$provider" \
		"pkcs11:object=CHAIN%20ORPHAN;type=cert" > chain.out 2> err.out; then
		assert_fail "expected to fail: p11-kit export-object --chain"
	fi

	: ${DIFF=diff}
	if ! ${DIFF} chain.exp chain.out > chain.diff; then
		sed 's/^/# /' chain.diff
		assert_fail "output contains incorrect result"
	fi
	assert_contains err.out "issuer certificate not found"
}

# Certificates issuing each other must not loop forever; the
# certificates found so far are printed and the command fails.
test_export_chain_cycle() {
	cat > chain.exp <<EOF
-----BEGIN CERTIFICATE-----
MIIBejCCAR+gAwIBAgIUBTl2EsXUBFqRVUPUntEiztUAmykwCgYIKoZIzj0EAwIw
EjEQMA4GA1UEAwwHQ3ljbGUgQjAeFw0yNjEyMTcxNTE3NThaFw0zNjEyMTQxNTE3
NThaMBIxEDAOBgNVBAMMB0N5Y2xlIEEwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNC
AAS7sTIaK+MkoGfIVnuW4diP8KSi9AKZ7ztLXHDTwrftkP1ONRJz6ZwlIKCPhPHI
/OKLtBQ7ctYrA4FGQnoNzuMUo1MwUTAPBgNVHRMBAf8EBTADAQH/MB0GA1UdDgQW
BBSDdlOb166DPdV2m8SPjiXisbJ42TAfBgNVHSMEGDAWgBQlDPovX2jKjlpl0JRw
arpJ8VsgITAKBggqhkjOPQQDAgNJADBGAiEAgnK523d+zFAIFPDSXb8Olw3mflFZ
s58DF/53f9RG6YYCIQDyLnaovp3aGjA2gqYILtaplZEBQstjVp+Ogh5C9qdWlw==
-----END CERTIFICATE-----
-----BEGIN CERTIFICATE-----
MIIBeDCCAR+gAwIBAgIUJ5VeSnd+zk3Nh/f3VEZHlGEHb/YwCgYIKoZIzj0EAwIw
EjEQMA4GA1UEAwwHQ3ljbGUgQTAeFw0yNjEyMTcxNTE3NThaFw0zNjEyMTQxNTE3
NThaMBIxEDAOBgNVBAMMB0N5Y2xlIEIwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNC
AASpIJzdWLAL/2SAc4WlyDF9TccUAiWW22PF7nW+o4IggyMZBFjfAiDr4GHBJ7e6
3+MrZ8LMoV/TxpEkSy4uTcPNo1MwUTAPBgNVHRMBAf8EBTADAQH/MB0GA1UdDgQW
BBQlDPovX2jKjlpl0JRwarpJ8VsgITAfBgNVHSMEGDAWgBSDdlOb166DPdV2m8SP
jiXisbJ42TAKBggqhkjOPQQDAgNHADBEAiAH1iGig3TZ5MMVjx2S/swoAHoFLC3R
ZKjVvj/pk9V6zAIgYpzjUAr1mC3XCMQb885Xx4TFipDx5Tw0n7qOcE2DYqA=
-----END CERTIFICATE-----
EOF

	if "$abs_top_builddir"/p11-kit/p11-kit-testable export-object --chain \
		--provider="$provider" \
		"pkcs11:object=CYCLE%20A;type=cert" > chain.out 2> err.out; then
		assert_fail "expected to fail: p11-kit export-object --chain"
	fi

	: ${DIFF=diff}
	if ! ${DIFF} chain.exp chain.out > chain.diff; then
		sed 's/^/# /' chain.diff
		assert_fail "output contains incorrect result"
	fi
	assert_contains err.out "cycle"
}

# --chain only makes sense for certificates.
test_export_chain_public_key() {
	if "$abs_top_builddir"/p11-kit/p11-kit-testable export-object --chain \
		--provider="$provider" \
		"pkcs11:object=CHAIN%20PUBLIC%20KEY;type=public" > chain.out 2> err.out; then
		assert_fail "expected to fail: p11-kit export-object --chain"
	fi

	if test -s chain.out; then
		assert_fail "output should be empty"
	fi
	assert_contains err.out "can only be used with a certificate"
}

run test_export_chain test_export_without_chain \
    test_export_chain_self_signed test_export_chain_duplicate_issuer \
    test_export_chain_missing_issuer test_export_chain_cycle \
    test_export_chain_public_key

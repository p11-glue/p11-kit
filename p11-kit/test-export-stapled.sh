#!/bin/sh

test "${abs_top_builddir+set}" = set || {
	echo "set abs_top_builddir" 1>&2
	exit 1
}

. "$abs_top_builddir/common/test-init.sh"

setup() {
	testdir=$PWD/test-export-stapled-$$
	test -d "$testdir" || mkdir "$testdir"
	cd "$testdir" || exit 1
	# The mock module with the attached extensions is not part of
	# the configured fixtures; load it explicitly so that it does
	# not affect the object listings of other tests.
	provider="$abs_top_builddir/p11-kit/mock-sixteen.so"
}

teardown() {
	rm -rf "$testdir"
}

# export-object --stapled merges the attached extensions into the
# certificate: basicConstraints CA:TRUE replaces the CA:FALSE in the
# certificate, and the keyUsage and extendedKeyUsage extensions are
# appended in OID order, even though the token returns them in a
# different order and returns the extendedKeyUsage twice.  The
# attached extension for another public key is not included.
test_export_stapled() {
	cat > stapled.exp <<EOF
-----BEGIN CERTIFICATE-----
MIIBrjCCAVSgAwIBAgIUPBjcU7UFoM7n6KQe0/NWeywCS6UwCgYIKoZIzj0EAwIw
FzEVMBMGA1UEAwwMU3RhcGxlZCBDZXJ0MB4XDTI2MTIxNzE1MzQxNloXDTM2MTIx
NDE1MzQxNlowFzEVMBMGA1UEAwwMU3RhcGxlZCBDZXJ0MFkwEwYHKoZIzj0CAQYI
KoZIzj0DAQcDQgAECPm9CRpc8QN+W3asCk18IK0XglUisSMQIcEB66iX0Y7l5t4n
CqEnKso7SEFegK4U5eD6+2WHqk1TeUOW6AwUz6N+MHwwHwYDVR0jBBgwFoAUeA1X
2xhpr942K8sPLj94Srm3PF4wEgYDVR0TAQH/BAgwBgEB/wIBADAdBgNVHQ4EFgQU
eA1X2xhpr942K8sPLj94Srm3PF4wDgYDVR0PAQH/BAQDAgKEMBYGA1UdJQEB/wQM
MAoGCCsGAQUFBwMBMAoGCCqGSM49BAMCA0gAMEUCIQCHW2MVlu/rGykBt2lIRoHm
MkGJiFuRhls3eFikOhXSTQIgNuSJk+vxHGJfiS5Yx6iOxCbZKldua6b46U+FOL2v
O+s=
-----END CERTIFICATE-----
EOF

	if ! "$abs_top_builddir"/p11-kit/p11-kit-testable export-object -q --stapled \
		--provider="$provider" \
		"pkcs11:object=STAPLED%20CERT;type=cert" > stapled.out; then
		assert_fail "unable to run: p11-kit export-object --stapled"
	fi

	: ${DIFF=diff}
	if ! ${DIFF} stapled.exp stapled.out > stapled.diff; then
		sed 's/^/# /' stapled.diff
		assert_fail "output contains incorrect result"
	fi
}

# Without --stapled only the certificate itself is printed.
test_export_without_stapled() {
	cat > stapled.exp <<EOF
-----BEGIN CERTIFICATE-----
MIIBgDCCASagAwIBAgIUPBjcU7UFoM7n6KQe0/NWeywCS6UwCgYIKoZIzj0EAwIw
FzEVMBMGA1UEAwwMU3RhcGxlZCBDZXJ0MB4XDTI2MTIxNzE1MzQxNloXDTM2MTIx
NDE1MzQxNlowFzEVMBMGA1UEAwwMU3RhcGxlZCBDZXJ0MFkwEwYHKoZIzj0CAQYI
KoZIzj0DAQcDQgAECPm9CRpc8QN+W3asCk18IK0XglUisSMQIcEB66iX0Y7l5t4n
CqEnKso7SEFegK4U5eD6+2WHqk1TeUOW6AwUz6NQME4wHwYDVR0jBBgwFoAUeA1X
2xhpr942K8sPLj94Srm3PF4wDAYDVR0TAQH/BAIwADAdBgNVHQ4EFgQUeA1X2xhp
r942K8sPLj94Srm3PF4wCgYIKoZIzj0EAwIDSAAwRQIhAIdbYxWW7+sbKQG3aUhG
geYyQYmIW5GGWzd4WKQ6FdJNAiA25ImT6/EcYl+JLljHqI7EJtkqV25rpvjpT4U4
va876w==
-----END CERTIFICATE-----
EOF

	if ! "$abs_top_builddir"/p11-kit/p11-kit-testable export-object -q \
		--provider="$provider" \
		"pkcs11:object=STAPLED%20CERT;type=cert" > stapled.out; then
		assert_fail "unable to run: p11-kit export-object"
	fi

	: ${DIFF=diff}
	if ! ${DIFF} stapled.exp stapled.out > stapled.diff; then
		sed 's/^/# /' stapled.diff
		assert_fail "output contains incorrect result"
	fi
}

# A v1 certificate has no extensions; stapling adds them and raises
# the version to v3.
test_export_stapled_v1() {
	cat > stapled.exp <<EOF
-----BEGIN CERTIFICATE-----
MIIBRTCB7KADAgECAhRdT6v0bPeT2DpBVVSMe1/99G2Q/TAKBggqhkjOPQQDAjAV
MRMwEQYDVQQDDApTdGFwbGVkIFYxMB4XDTI2MTIxNzE1MzQxN1oXDTM2MTIxNDE1
MzQxN1owFTETMBEGA1UEAwwKU3RhcGxlZCBWMTBZMBMGByqGSM49AgEGCCqGSM49
AwEHA0IABFQasKLtH3Yd+L2AOpJRCooPib3cnJhFCjQLzGompSLga13rJ6HQcYnQ
WT2oURG6vcjC34vr3zDZmfMTzfV0FdajGjAYMBYGA1UdJQEB/wQMMAoGCCsGAQUF
BwMCMAoGCCqGSM49BAMCA0gAMEUCIFV7SVaAip299EPS4ofr8y9YLvxww4Ih3kjL
/TlTu+dBAiEArMe9smCscgAQgwc23ryPVNX+tIr+X5B+6ga7skZRxzM=
-----END CERTIFICATE-----
EOF

	if ! "$abs_top_builddir"/p11-kit/p11-kit-testable export-object -q --stapled \
		--provider="$provider" \
		"pkcs11:object=STAPLED%20V1;type=cert" > stapled.out; then
		assert_fail "unable to run: p11-kit export-object --stapled"
	fi

	: ${DIFF=diff}
	if ! ${DIFF} stapled.exp stapled.out > stapled.diff; then
		sed 's/^/# /' stapled.diff
		assert_fail "output contains incorrect result"
	fi
}

# A certificate without attached extensions is exported as it is.
test_export_stapled_none() {
	cat > stapled.exp <<EOF
-----BEGIN CERTIFICATE-----
MIIBgzCCASigAwIBAgIUe21jortN4zn9SMxtP7kekoEA9REwCgYIKoZIzj0EAwIw
GDEWMBQGA1UEAwwNU3RhcGxlZCBQbGFpbjAeFw0yNjEyMTcxNTM0MTZaFw0zNjEy
MTQxNTM0MTZaMBgxFjAUBgNVBAMMDVN0YXBsZWQgUGxhaW4wWTATBgcqhkjOPQIB
BggqhkjOPQMBBwNCAAR5U2HiMERhvabzk/rWOsNUXWI0MytOlI1TW/hPUEAJiJ2A
+0Y9hlAgtew6ciMK8ew49AkFPoNCIfkYKktbzZgio1AwTjAdBgNVHQ4EFgQUV5aa
A/nyWUCLhik/tMRE8BreQ50wHwYDVR0jBBgwFoAUV5aaA/nyWUCLhik/tMRE8Bre
Q50wDAYDVR0TAQH/BAIwADAKBggqhkjOPQQDAgNJADBGAiEA+AXrGPYqz86uwuDa
5/p9SePR0OcGQwQmxLp6kfehP+UCIQCsOmjYWhQJi2rf5xn7C+HF9GjT/RHH77bb
fiyjV1xOSw==
-----END CERTIFICATE-----
EOF

	if ! "$abs_top_builddir"/p11-kit/p11-kit-testable export-object -q --stapled \
		--provider="$provider" \
		"pkcs11:object=STAPLED%20PLAIN;type=cert" > stapled.out; then
		assert_fail "unable to run: p11-kit export-object --stapled"
	fi

	: ${DIFF=diff}
	if ! ${DIFF} stapled.exp stapled.out > stapled.diff; then
		sed 's/^/# /' stapled.diff
		assert_fail "output contains incorrect result"
	fi
}

# Two different attached extensions with the same OID are an error.
test_export_stapled_duplicate() {
	if "$abs_top_builddir"/p11-kit/p11-kit-testable export-object --stapled \
		--provider="$provider" \
		"pkcs11:object=STAPLED%20DUP;type=cert" > stapled.out 2> err.out; then
		assert_fail "expected to fail: p11-kit export-object --stapled"
	fi

	if test -s stapled.out; then
		assert_fail "output should be empty"
	fi
	assert_contains err.out "same OID"
}

# A malformed attached extension is an error.
test_export_stapled_broken() {
	if "$abs_top_builddir"/p11-kit/p11-kit-testable export-object --stapled \
		--provider="$provider" \
		"pkcs11:object=STAPLED%20BROKEN;type=cert" > stapled.out 2> err.out; then
		assert_fail "expected to fail: p11-kit export-object --stapled"
	fi

	if test -s stapled.out; then
		assert_fail "output should be empty"
	fi
	assert_contains err.out "invalid attached certificate extension"
}

# A certificate value that is not a certificate cannot be stapled.
test_export_stapled_garbage() {
	if "$abs_top_builddir"/p11-kit/p11-kit-testable export-object --stapled \
		--provider="$provider" \
		"pkcs11:object=STAPLED%20GARBAGE;type=cert" > stapled.out 2> err.out; then
		assert_fail "expected to fail: p11-kit export-object --stapled"
	fi

	if test -s stapled.out; then
		assert_fail "output should be empty"
	fi
	assert_contains err.out "failed to parse certificate"
}

# --stapled only makes sense for certificates.
test_export_stapled_public_key() {
	if "$abs_top_builddir"/p11-kit/p11-kit-testable export-object --stapled \
		--provider="$provider" \
		"pkcs11:object=STAPLED%20PUBLIC%20KEY;type=public" > stapled.out 2> err.out; then
		assert_fail "expected to fail: p11-kit export-object --stapled"
	fi

	if test -s stapled.out; then
		assert_fail "output should be empty"
	fi
	assert_contains err.out "can only be used with a certificate"
}

run test_export_stapled test_export_without_stapled \
    test_export_stapled_v1 test_export_stapled_none \
    test_export_stapled_duplicate test_export_stapled_broken \
    test_export_stapled_garbage test_export_stapled_public_key

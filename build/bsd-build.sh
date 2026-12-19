#!/bin/sh
#
# Build and test p11-kit with meson on a BSD system.  This mirrors the
# setup, build, test and install steps of .github/actions/basic-meson,
# which cannot be used from inside the VM that the BSD jobs run in.

set -ex

BUILDDIR="$PWD/builddir"
INSTALLDIR="$PWD/installdir"

mkdir -p "$INSTALLDIR/etc/pki/ca-trust-source" \
	 "$INSTALLDIR/share/pki/ca-trust-source"

meson setup "$BUILDDIR" \
	-Dprefix="$INSTALLDIR" \
	-Dlibdir="$INSTALLDIR/lib" \
	-Dsysconfdir="$INSTALLDIR/etc" \
	-Dtrust_paths="$INSTALLDIR/etc/pki/ca-trust-source:$INSTALLDIR/share/pki/ca-trust-source" \
	-Dsystemd=disabled \
	-Dbash_completion=disabled \
	-Dpost_install_test=true \
	-Denv_override_paths=enabled \
	$MESON_BUILD_OPTS

ninja -C "$BUILDDIR"

if ! P11_KIT_DEBUG=all meson test -C "$BUILDDIR" $MESON_TEST_OPTS; then
	cat "$BUILDDIR/meson-logs/testlog.txt"
	exit 1
fi

# This is necessary for 'trust/test-extract.sh'
mkdir -p "$INSTALLDIR/libexec/p11-kit"
ln -sf /usr/bin/true "$INSTALLDIR/libexec/p11-kit/trust-extract-compat"

ninja -C "$BUILDDIR" install

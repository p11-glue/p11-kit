#!/bin/sh

# Check that this version of p11-kit talks over RPC to another one, in
# both directions, and where CK_ULONG is 32 and 64 bits:
#
#   build/rpc-interop.sh OLD-SOURCE-DIR WORK-DIR
#
# Builds both source trees for x86_64 and i686, which takes a gcc that
# supports -m32, and runs each client against each server, except for
# those where both ends are the old version.

set -eu

if test $# -ne 2; then
	echo "usage: rpc-interop.sh OLD-SOURCE-DIR WORK-DIR" >&2
	exit 2
fi

new=$(cd "$(dirname "$0")/.." && pwd)
old=$(cd "$1" && pwd)
mkdir -p "$2"
work=$(cd "$2" && pwd)

cat > "$work/i686.txt" <<EOF
[binaries]
c = 'gcc'
strip = 'strip'
pkgconfig = 'false'

[built-in options]
c_args = ['-m32']
c_link_args = ['-m32']

[host_machine]
system = 'linux'
cpu_family = 'x86'
cpu = 'i686'
endian = 'little'
EOF

# build VERSION BITS
build() {
	case $1 in
	old) src=$old ;;
	new) src=$new ;;
	esac
	case $2 in
	32) cross="--cross-file=$work/i686.txt" ;;
	64) cross= ;;
	esac
	# shellcheck disable=SC2086
	meson setup "$work/$1-$2" "$src" $cross \
		-Dlibffi=disabled -Dtrust_module=disabled -Dsystemd=disabled \
		-Dbash_completion=disabled -Dnls=false &&
	ninja -j "$jobs" -C "$work/$1-$2"
}

# The four builds run at the same time and share the CPUs
jobs=$((($(nproc) + 3) / 4))

pids=
for tree in "old 32" "old 64" "new 32" "new 64"; do
	# shellcheck disable=SC2086
	set -- $tree
	build "$1" "$2" > "$work/build-$1-$2.log" 2>&1 &
	pids="$pids $!:$1-$2"
done
for job in $pids; do
	if ! wait "${job%%:*}"; then
		cat "$work/build-${job#*:}.log"
		echo "couldn't build ${job#*:}" >&2
		exit 1
	fi
done

for bits in 32 64; do
	gcc -m$bits -I"$work/new-$bits" -I"$new/common" \
		-o "$work/client-$bits" "$new/build/rpc-interop-client.c" -ldl
done

# run SERVER CLIENT: print the results of the client on one line
run() {
	dir="$work/run-$1-$2"
	mkdir -p "$dir"
	(
		unset P11_KIT_SERVER_ADDRESS P11_KIT_SERVER_PID
		XDG_RUNTIME_DIR=$dir
		P11_KIT_PRIVATEDIR=$work/$1/p11-kit
		export XDG_RUNTIME_DIR P11_KIT_PRIVATEDIR
		timeout 30 "$work/$1/p11-kit/p11-kit-server-testable" -s \
			--provider "$work/$1/p11-kit/mock-one.so" pkcs11: \
			> "$dir/env" 2> "$dir/server.err" < /dev/null
		# shellcheck disable=SC1091
		. "$dir/env"
		trap 'kill "$P11_KIT_SERVER_PID"' EXIT
		# The server prints the address before it listens there
		i=0
		while test ! -S "${P11_KIT_SERVER_ADDRESS#unix:path=}"; do
			if test $i -eq 100; then
				echo "no socket at $P11_KIT_SERVER_ADDRESS" >&2
				exit 1
			fi
			sleep 0.1
			i=$((i + 1))
		done
		timeout 30 "$work/client-${2#*-}" "$work/$2/p11-kit/p11-kit-client.so" \
			2> "$dir/client.err"
	) | tr '\n' ' '
}

# check SERVER CLIENT OPERATION RESULT...: fail unless one of the results
# is what the client got
check() {
	server=$1 client=$2 operation=$3
	shift 3
	for result; do
		case " $results" in
		*" $operation=$result "*) return ;;
		esac
	done
	echo "FAIL: $client client, $server server: $operation should be: $*" >&2
	failed=1
}

failed=0
for server in old-32 old-64 new-32 new-64; do
	for client in old-32 old-64 new-32 new-64; do
		case "$server $client" in
		old-*\ old-*) continue ;;
		esac

		results=$(run "$server" "$client")
		echo "$client client, $server server: $results"

		if test "${server#*-}" = "${client#*-}"; then
			# The same CK_ULONG: everything works
			check "$server" "$client" find ok
			check "$server" "$client" size ok
			check "$server" "$client" read ok
		elif test "${server%-*}" = new; then
			# Another CK_ULONG, but the server copes with that.  An
			# old client may still refuse the size it is told.
			check "$server" "$client" find ok
			check "$server" "$client" read ok
			case $client in
			new-*) check "$server" "$client" size ok ;;
			old-*) check "$server" "$client" size ok error ;;
			esac
		else
			# An old server may fail, but not with a wrong value.
			# Whether it finds an object by a ulong attribute is
			# up to that server alone.
			check "$server" "$client" size ok error
			check "$server" "$client" read ok small error
		fi

		# A short buffer is never CKR_OK
		case $client in
		new-*) check "$server" "$client" short small ;;
		old-*) check "$server" "$client" short small error ;;
		esac
	done
done

exit $failed

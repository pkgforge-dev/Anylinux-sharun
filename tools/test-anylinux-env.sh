#!/bin/sh

# Checks that anylinux.so removes AppDir bound variables from the environment
# of host programs, also when the app removed APPDIR from its own environment
# and only SHARUN_DIR is left, like the OpenCode desktop app does for its
# sidecar server, which later starts the user's shell.
#
# The host program is /usr/bin/env started by sh, so what it prints is the
# environment it received. Needs a dynamic sh and env on the host.
#
#   usage: test-anylinux-env.sh <anylinux.so>

set -u

so=$1
case $so in
/*) ;;
*) so=$PWD/$so ;;
esac

app=/tmp/anylinux-test-appdir
failed=0

# run_env <variable assignments for env -i>...
# prints the environment of the host program
run_env() {
	env -i PATH=/usr/bin:/bin LD_PRELOAD="$so" "$@" /bin/sh -c 'exec /usr/bin/env'
}

# expect <name> <absent|present> <variable> <variable assignments>...
expect() {
	name=$1 want=$2 var=$3
	shift 3
	if run_env "$@" | grep -q "^$var="; then
		got=present
	else
		got=absent
	fi
	if [ "$got" = "$want" ]; then
		echo "ok: $name"
	else
		echo "FAIL: $name: $var is $got in the host program, expected $want"
		failed=1
	fi
}

expect "APPDIR set, LD_LIBRARY_PATH is removed" absent LD_LIBRARY_PATH \
	APPDIR=$app LD_LIBRARY_PATH=$app/lib

expect "only SHARUN_DIR set, LD_LIBRARY_PATH is removed" absent LD_LIBRARY_PATH \
	SHARUN_DIR=$app LD_LIBRARY_PATH=$app/lib

expect "only SHARUN_DIR set, GCONV_PATH is removed" absent GCONV_PATH \
	SHARUN_DIR=$app GCONV_PATH=$app/lib/gconv

expect "only SHARUN_DIR set, LD_PRELOAD with anylinux.so is removed" absent LD_PRELOAD \
	SHARUN_DIR=$app

expect "only SHARUN_DIR set, LD_LIBRARY_PATH of the user is kept" present LD_LIBRARY_PATH \
	SHARUN_DIR=$app LD_LIBRARY_PATH=/opt/user/lib

# control: without APPDIR and SHARUN_DIR nothing is cleaned, this proves
# the checks above can see the variable
expect "no APPDIR and no SHARUN_DIR, LD_LIBRARY_PATH is kept" present LD_LIBRARY_PATH \
	LD_LIBRARY_PATH=$app/lib

exit $failed

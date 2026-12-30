#!/bin/sh

# Checks SHARUN_HOST_LIBRARY_PATH handling:
#   1. AppRun always overwrites any inherited SHARUN_HOST_LIBRARY_PATH, only exports
#      existing host directories and folds SHARUN_FALLBACK_LIBRARY_PATH in.
#   2. A non-AppRun launch reuses SHARUN_HOST_LIBRARY_PATH when it is set and computes
#      it only when it is missing.
#   3. --library-path carries the AppDir lib.path entries followed by
#      SHARUN_HOST_LIBRARY_PATH.
#
#   usage: test-host-library-path.sh <sharun>

set -u

sharun=$1
case $sharun in
/*) ;;
*) sharun=$PWD/$sharun ;;
esac

cc=${CC:-cc}
if ! command -v "$cc" >/dev/null 2>&1; then
	echo 'SKIP: no C compiler to build the probe payload'
	exit 0
fi

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT INT TERM
app=$tmp/AppDir
hostprobe=$tmp/hostprobe
fallback=$tmp/fallback
inherited=$tmp/inherited
mkdir -p "$app/bin" "$app/lib/extra" "$app/.bin" "$hostprobe" "$fallback" "$inherited"

cat > "$tmp/probe.c" <<'C'
const char *probe_msg(void) { return "probe-ok"; }
C
cat > "$tmp/hostprobe.c" <<'C'
const char *hostprobe_msg(void) { return "host-ok"; }
C
cat > "$tmp/hostprobe_dup.c" <<'C'
const char *probe_msg(void) { return "host-bad"; }
C
cat > "$tmp/main.c" <<'C'
#include <stdio.h>
#include <stdlib.h>
const char *probe_msg(void);
const char *hostprobe_msg(void);
int main(void)
{
	const char *h = getenv("SHARUN_HOST_LIBRARY_PATH");
	const char *f = getenv("SHARUN_FALLBACK_LIBRARY_PATH");
	printf("probe=%s host=%s\n", probe_msg(), hostprobe_msg());
	printf("SHARUN_HOST_LIBRARY_PATH=%s\n", h ? h : "");
	printf("SHARUN_FALLBACK_LIBRARY_PATH=%s\n", f ? f : "");
	return 0;
}
C

"$cc" -shared -fPIC -Wl,-soname,libprobe.so \
	-o "$app/lib/extra/libprobe.so" "$tmp/probe.c" || exit 1
"$cc" -shared -fPIC -Wl,-soname,libprobe.so \
	-o "$hostprobe/libprobe.so" "$tmp/hostprobe_dup.c" || exit 1
"$cc" -shared -fPIC -Wl,-soname,libhostprobe.so \
	-o "$hostprobe/libhostprobe.so" "$tmp/hostprobe.c" || exit 1
"$cc" -o "$app/.bin/prog" "$tmp/main.c" \
	-L"$app/lib/extra" -L"$hostprobe" -Wl,--no-as-needed -lprobe -lhostprobe || exit 1

# Copy the system libraries the payload needs into the AppDir, but not the
# two probe libraries: those must come through --library-path.
for l in $(LD_LIBRARY_PATH="$app/lib/extra:$hostprobe" ldd "$app/.bin/prog" 2>/dev/null |
	awk '{ for (i = 1; i <= NF; i++) if ($i ~ /^\//) print $i }'); do
	case $l in
	"$app"/*|"$hostprobe"/*) ;;
	*) cp -L "$l" "$app/lib/" 2>/dev/null ;;
	esac
done

cp "$sharun" "$app/sharun"
chmod +x "$app/sharun"
ln "$app/sharun" "$app/AppRun"
ln "$app/sharun" "$app/bin/prog"
printf '[Desktop Entry]\nExec=prog\n' > "$app/app.desktop"
"$app/sharun" -g >/dev/null 2>&1

total=0
failed=0

# check <description> <condition exit status> handled by callers; this helper
# prints the result and updates the counters.
record() {
	total=$((total + 1))
	if [ "$2" = 0 ]; then
		printf 'ok:   %s\n' "$1"
	else
		failed=$((failed + 1))
		printf 'FAIL: %s\n' "$1"
		[ -n "${3:-}" ] && printf '      %s\n' "$3"
		[ -f "$tmp/err" ] && sed 's/^/      /' "$tmp/err"
	fi
}

all_exist() {
	for d in $(printf '%s' "$1" | tr ':' ' '); do
		[ -d "$d" ] || return 1
	done
	return 0
}

has_component() {
	case ":$1:" in
	*":$2:"*) return 0 ;;
	*) return 1 ;;
	esac
}

# 1. AppRun overrides an inherited SHARUN_HOST_LIBRARY_PATH, folds in the fallback
#    path, filters nonexistent directories, and finds both the bundle lib.path
#    library and the host library through --library-path.
out=$(env -i PATH=/nonexistent HOME="$tmp" \
	SHARUN_HOST_LIBRARY_PATH="$inherited:/nonexistent/inherited" \
	SHARUN_FALLBACK_LIBRARY_PATH="$hostprobe:/nonexistent/fallback:$fallback" \
	"$app/AppRun" 2>"$tmp/err")
rc=$?
hp=$(printf '%s\n' "$out" | sed -n 's/^SHARUN_HOST_LIBRARY_PATH=//p')
fb=$(printf '%s\n' "$out" | sed -n 's/^SHARUN_FALLBACK_LIBRARY_PATH=//p')
reason=
[ $rc = 0 ] || reason="exit $rc"
[ "$reason" = "" ] && ! printf '%s\n' "$out" | grep -q '^probe=probe-ok host=host-ok$' && \
	reason="bundle lib.path or host library was not found through --library-path"
[ "$reason" = "" ] && has_component "$hp" "$inherited" && \
	reason="inherited SHARUN_HOST_LIBRARY_PATH was not overridden"
[ "$reason" = "" ] && { ! has_component "$hp" "$hostprobe" || ! has_component "$hp" "$fallback"; } && \
	reason="fallback directories missing from SHARUN_HOST_LIBRARY_PATH: $hp"
[ "$reason" = "" ] && printf '%s' "$hp" | grep -q '/nonexistent/' && \
	reason="nonexistent directory kept in SHARUN_HOST_LIBRARY_PATH: $hp"
[ "$reason" = "" ] && ! all_exist "$hp" && \
	reason="SHARUN_HOST_LIBRARY_PATH contains a directory that does not exist: $hp"
[ "$reason" = "" ] && [ -n "$fb" ] && \
	reason="SHARUN_FALLBACK_LIBRARY_PATH leaked into the payload"
[ "$reason" = "" ] && printf '%s' "$hp" | grep -q "$app" && \
	reason="AppDir path leaked into SHARUN_HOST_LIBRARY_PATH: $hp"
record 'AppRun overrides SHARUN_HOST_LIBRARY_PATH, filters missing dirs, includes fallback' \
	"$([ -z "$reason" ] && echo 0 || echo 1)" "$reason"

# 2. A non-AppRun launch reuses a supplied SHARUN_HOST_LIBRARY_PATH, filters missing
#    directories and appends SHARUN_FALLBACK_LIBRARY_PATH at the end.
out=$(env -i PATH=/nonexistent HOME="$tmp" \
	SHARUN_HOST_LIBRARY_PATH="$hostprobe:/nonexistent/host" \
	SHARUN_FALLBACK_LIBRARY_PATH="$fallback:/nonexistent/fallback" \
	"$app/bin/prog" 2>"$tmp/err")
rc=$?
hp=$(printf '%s\n' "$out" | sed -n 's/^SHARUN_HOST_LIBRARY_PATH=//p')
fb=$(printf '%s\n' "$out" | sed -n 's/^SHARUN_FALLBACK_LIBRARY_PATH=//p')
reason=
[ $rc = 0 ] || reason="exit $rc"
[ "$reason" = "" ] && ! printf '%s\n' "$out" | grep -q '^probe=probe-ok host=host-ok$' && \
	reason="bundle lib.path or host library was not found through --library-path"
[ "$reason" = "" ] && [ "$hp" != "$hostprobe:$fallback" ] && \
	reason="expected $hostprobe:$fallback, got $hp"
[ "$reason" = "" ] && [ -n "$fb" ] && \
	reason="SHARUN_FALLBACK_LIBRARY_PATH leaked into the payload"
record 'non-AppRun reuses SHARUN_HOST_LIBRARY_PATH and appends the fallback path' \
	"$([ -z "$reason" ] && echo 0 || echo 1)" "$reason"

# 3. Without SHARUN_HOST_LIBRARY_PATH a non-AppRun launch computes and exports it.
out=$(env -i PATH=/nonexistent HOME="$tmp" \
	SHARUN_FALLBACK_LIBRARY_PATH="$hostprobe" \
	"$app/bin/prog" 2>"$tmp/err")
rc=$?
hp=$(printf '%s\n' "$out" | sed -n 's/^SHARUN_HOST_LIBRARY_PATH=//p')
fb=$(printf '%s\n' "$out" | sed -n 's/^SHARUN_FALLBACK_LIBRARY_PATH=//p')
reason=
[ $rc = 0 ] || reason="exit $rc"
[ "$reason" = "" ] && ! printf '%s\n' "$out" | grep -q '^probe=probe-ok host=host-ok$' && \
	reason="bundle lib.path or host library was not found through --library-path"
[ "$reason" = "" ] && ! has_component "$hp" "$hostprobe" && \
	reason="fallback directory missing from computed SHARUN_HOST_LIBRARY_PATH: $hp"
[ "$reason" = "" ] && ! all_exist "$hp" && \
	reason="computed SHARUN_HOST_LIBRARY_PATH contains a directory that does not exist: $hp"
[ "$reason" = "" ] && [ "$(printf '%s' "$hp" | tr ':' '\n' | grep -c .)" -lt 2 ] && \
	reason="computed SHARUN_HOST_LIBRARY_PATH has no host directories: $hp"
[ "$reason" = "" ] && [ -n "$fb" ] && \
	reason="SHARUN_FALLBACK_LIBRARY_PATH leaked into the payload"
record 'non-AppRun without SHARUN_HOST_LIBRARY_PATH computes and exports it' \
	"$([ -z "$reason" ] && echo 0 || echo 1)" "$reason"

# 4. LD_LIBRARY_PATH is not part of SHARUN_HOST_LIBRARY_PATH, but still reaches
#    --library-path, including when a .env sets it after AppRun exported the
#    host path.
printf 'LD_LIBRARY_PATH=%s\n' "$hostprobe" > "$app/.env"
out=$(env -i PATH=/nonexistent HOME="$tmp" "$app/AppRun" 2>"$tmp/err")
rc=$?
hp=$(printf '%s\n' "$out" | sed -n 's/^SHARUN_HOST_LIBRARY_PATH=//p')
reason=
[ $rc = 0 ] || reason="exit $rc"
[ "$reason" = "" ] && ! printf '%s\n' "$out" | grep -q '^probe=probe-ok host=host-ok$' && \
	reason="LD_LIBRARY_PATH from .env did not reach --library-path"
[ "$reason" = "" ] && has_component "$hp" "$hostprobe" && \
	reason="LD_LIBRARY_PATH leaked into SHARUN_HOST_LIBRARY_PATH: $hp"
rm -f "$app/.env"
record 'LD_LIBRARY_PATH stays separate from SHARUN_HOST_LIBRARY_PATH' \
	"$([ -z "$reason" ] && echo 0 || echo 1)" "$reason"

printf '%s of %s checks failed\n' "$failed" "$total"
[ "$failed" = 0 ]

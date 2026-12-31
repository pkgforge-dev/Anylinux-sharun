#!/bin/sh

# Checks ANYLINUX_INTERCEPT_EXECVE_PATHS in anylinux.so:
#   - dynamic ELF executables under the listed directories run through sharun
#   - /proc/self/exe readlink/readlinkat and AT_EXECFN report the target path
#   - posix_spawn/posix_spawnp and execve/execvp are intercepted
#   - no interception happens when the variable is unset
#
#   usage: test-anylinux-intercept.sh <sharun> <anylinux.so>

set -u

sharun=$1
anylinux=$2
case $sharun in
/*) ;;
*) sharun=$PWD/$sharun ;;
esac
case $anylinux in
/*) ;;
*) anylinux=$PWD/$anylinux ;;
esac

cc=${CC:-cc}
if ! command -v "$cc" >/dev/null 2>&1; then
	echo 'SKIP: no C compiler to build the test binaries'
	exit 0
fi

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT INT TERM
app=$tmp/AppDir
ext=$tmp/external
mkdir -p "$app/bin" "$app/lib/sharun-preload" "$ext"

cat > "$tmp/child.c" <<'C'
#define _GNU_SOURCE
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/auxv.h>
#include <unistd.h>

extern char **environ;

static void print_libc(void)
{
	FILE *maps = fopen("/proc/self/maps", "r");
	char line[PATH_MAX + 256];
	if (!maps) return;
	while (fgets(line, sizeof line, maps)) {
		if (!strstr(line, "libc.so.6")) continue;
		char *path = strchr(line, '/');
		if (!path) continue;
		path[strcspn(path, "\n")] = '\0';
		printf("libc=%s\n", path);
		break;
	}
	fclose(maps);
}

int main(int argc, char **argv)
{
	if (argc > 1 && strcmp(argv[1], "selfexec") == 0) {
		char *next[] = { argv[0], (char *)"selfexec-done", NULL };
		execve("/proc/self/exe", next, environ);
		perror("execve /proc/self/exe");
		return 5;
	}
	char exe[PATH_MAX];
	char exe_at[PATH_MAX];
	ssize_t n = readlink("/proc/self/exe", exe, sizeof exe - 1);
	if (n < 0) return 2;
	exe[n] = '\0';
	n = readlinkat(AT_FDCWD, "/proc/self/exe", exe_at, sizeof exe_at - 1);
	if (n < 0) return 2;
	exe_at[n] = '\0';
	unsigned long execfn = getauxval(AT_EXECFN);
	printf("exe=%s\n", exe);
	printf("exe_at=%s\n", exe_at);
	printf("execfn=%s\n", execfn ? (char *)execfn : "");
	printf("argv0=%s\n", argv[0]);
	printf("arg1=%s\n", argc > 1 ? argv[1] : "");
	printf("marker=%s\n",
	       getenv("_SHARUN_TARGET_EXE") ? "set" : "unset");
	print_libc();
	return 0;
}
C

cat > "$tmp/parent.c" <<'C'
#define _GNU_SOURCE
#include <spawn.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;

int main(int argc, char **argv)
{
	const char *mode = argc > 1 ? argv[1] : "spawn";
	const char *child = argc > 2 ? argv[2] : "";
	const char *arg = strcmp(mode, "spawn-selfexec") == 0 ? "selfexec" : "hello";
	pid_t pid;
	char *args[] = { (char *)child, (char *)arg, NULL };
	int status = 0;

	if (strcmp(mode, "spawn") == 0 || strcmp(mode, "spawn-selfexec") == 0) {
		int rc = posix_spawn(&pid, child, NULL, NULL, args, environ);
		if (rc != 0) return 2;
	} else if (strcmp(mode, "spawnp") == 0) {
		int rc = posix_spawnp(&pid, child, NULL, NULL, args, environ);
		if (rc != 0) return 2;
	} else {
		pid = fork();
		if (pid < 0) return 2;
		if (pid == 0) {
			if (strcmp(mode, "execve") == 0)
				execve(child, args, environ);
			else
				execvp(child, args);
			_exit(2);
		}
	}
	if (waitpid(pid, &status, 0) < 0) return 2;
	return WIFEXITED(status) ? WEXITSTATUS(status) : 3;
}
C

"$cc" -O2 -o "$ext/child" "$tmp/child.c" || exit 1
"$cc" -O2 -D_FORTIFY_SOURCE=2 -o "$ext/child-fortified" "$tmp/child.c" || exit 1
"$cc" -O2 -o "$ext/parent" "$tmp/parent.c" || exit 1

cp "$sharun" "$app/sharun"
chmod +x "$app/sharun"
cp "$anylinux" "$app/lib/sharun-preload/anylinux.so"

for b in "$ext/child" "$ext/child-fortified" "$ext/parent" "$anylinux"; do
	ldd "$b" 2>/dev/null |
		awk '{ for (i = 1; i <= NF; i++) if ($i ~ /^\//) print $i }'
done | sort -u | while IFS= read -r lib; do
	cp -L "$lib" "$app/lib/" 2>/dev/null || :
done

total=0
failed=0

check() {
	total=$((total + 1))
	if [ "$2" = 0 ]; then
		printf 'ok:   %s\n' "$1"
	else
		failed=$((failed + 1))
		printf 'FAIL: %s\n' "$1"
		[ -n "${3:-}" ] && printf '      %s\n' "$3"
	fi
}

run_case() {
	description=$1
	mode=$2
	child=$3
	expect_arg=$4
	cwd=${5:-}
	case $child in
	*/*) expected=$child ;;
	*) expected=$ext/child ;;
	esac
	if [ -n "$cwd" ]; then
		out=$(cd "$cwd" && env -i PATH="$ext:/usr/bin:/bin" HOME="$tmp" \
			APPDIR="$app" ANYLINUX_INTERCEPT_EXECVE_PATHS="$ext" \
			"$app/sharun" "$ext/parent" "$mode" "$child" 2>"$tmp/err")
	else
		out=$(env -i PATH="$ext:/usr/bin:/bin" HOME="$tmp" APPDIR="$app" \
			ANYLINUX_INTERCEPT_EXECVE_PATHS="$ext" \
			"$app/sharun" "$ext/parent" "$mode" "$child" 2>"$tmp/err")
	fi
	rc=$?
	reason=
	[ $rc = 0 ] || reason="parent exited $rc: $(cat "$tmp/err")"
	[ -z "$reason" ] && ! printf '%s\n' "$out" | grep -qx "exe=$expected" && \
		reason="readlink /proc/self/exe wrong: $out"
	[ -z "$reason" ] && ! printf '%s\n' "$out" | grep -qx "exe_at=$expected" && \
		reason="readlinkat /proc/self/exe wrong: $out"
	[ -z "$reason" ] && ! printf '%s\n' "$out" | grep -qx "execfn=$expected" && \
		reason="AT_EXECFN wrong: $out"
	[ -z "$reason" ] && ! printf '%s\n' "$out" | grep -qx "argv0=$child" && \
		reason="argv[0] wrong: $out"
	[ -z "$reason" ] && ! printf '%s\n' "$out" | grep -qx "arg1=$expect_arg" && \
		reason="argument lost: $out"
	[ -z "$reason" ] && ! printf '%s\n' "$out" | grep -qx "marker=unset" && \
		reason="target marker leaked: $out"
	[ -z "$reason" ] && ! printf '%s\n' "$out" | grep -q "^libc=$app/lib/" && \
		reason="target did not use AppImage libraries: $out"
	check "$description" "$([ -z "$reason" ] && echo 0 || echo 1)" "$reason"
}

run_case 'posix_spawn absolute path is intercepted' spawn "$ext/child" hello
run_case 'posix_spawnp searches PATH and intercepts' spawnp child hello
run_case 'execve absolute path is intercepted' execve "$ext/child" hello
run_case 'execve relative path is intercepted' execve child hello "$ext"
run_case 'execvp searches PATH and intercepts' execvp child hello
run_case 'fortified readlink calls are intercepted' spawn "$ext/child-fortified" hello
run_case 'execve /proc/self/exe re-execs the target' spawn-selfexec "$ext/child" selfexec-done

out=$(env -i PATH="$ext:/usr/bin:/bin" HOME="$tmp" APPDIR="$app" \
	"$app/sharun" "$ext/parent" spawn "$ext/child" 2>"$tmp/err")
rc=$?
reason=
[ $rc = 0 ] || reason="parent exited $rc: $(cat "$tmp/err")"
[ -z "$reason" ] && ! printf '%s\n' "$out" | grep -qx "exe=$ext/child" && \
	reason="readlink /proc/self/exe wrong: $out"
[ -z "$reason" ] && ! printf '%s\n' "$out" | grep -qx "marker=unset" && \
	reason="marker set without interception: $out"
[ -z "$reason" ] && printf '%s\n' "$out" | grep -q "^libc=$app/lib/" && \
	reason="unset variable still used AppImage libraries: $out"
check 'unset ANYLINUX_INTERCEPT_EXECVE_PATHS does not intercept' \
	"$([ -z "$reason" ] && echo 0 || echo 1)" "$reason"

printf '%s of %s checks failed\n' "$failed" "$total"
[ "$failed" = 0 ]

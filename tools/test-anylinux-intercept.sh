#!/bin/sh

# Checks ANYLINUX_INTERCEPT_EXECVE_PATHS in exec-intercept.so:
#   - dynamic ELF executables under the listed directories run through sharun
#   - /proc/self/exe readlink/readlinkat (plain and fortified) and AT_EXECFN
#     report the target path
#   - posix_spawn/posix_spawnp and execve/execvp are intercepted
#   - /proc/self/exe self-reexec works
#   - targets outside the list, inside the AppDir, or when the variable is
#     unset are not intercepted
#
#   usage: test-anylinux-intercept.sh <sharun> <exec-intercept.so>

set -u

sharun=$1
helper=$2
case $sharun in
/*) ;;
*) sharun=$PWD/$sharun ;;
esac
case $helper in
/*) ;;
*) helper=$PWD/$helper ;;
esac

cc=${CC:-cc}
if ! command -v "$cc" >/dev/null 2>&1; then
	echo "ERROR: C compiler '$cc' not found" >&2
	exit 1
fi
if ! command -v ldd >/dev/null 2>&1; then
	echo 'ERROR: ldd not found' >&2
	exit 1
fi

tmp=$(mktemp -d) || exit 1
tmp=$(cd "$tmp" && pwd -P) || exit 1
trap 'rm -rf "$tmp"' EXIT INT TERM
app=$tmp/AppDir
ext=$tmp/external
outside=$tmp/outside
mkdir -p "$app/bin" "$app/.bin" "$app/lib/sharun-preload" "$ext" "$outside"

cat > "$tmp/child.c" <<'C'
#define _GNU_SOURCE
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/auxv.h>
#include <unistd.h>

#ifndef _SC_MINSIGSTKSZ
#define _SC_MINSIGSTKSZ 249
#endif
#ifndef _SC_SIGSTKSZ
#define _SC_SIGSTKSZ 250
#endif

extern char **environ;

/* Keep the length opaque so _FORTIFY_SOURCE emits the _chk readlink calls. */
static size_t opaque_size(size_t value)
{
	volatile size_t opaque = value;
	return opaque;
}

static int map_contains(const char *needle)
{
	FILE *maps = fopen("/proc/self/maps", "r");
	char line[PATH_MAX + 256];
	int found = 0;
	if (!maps) return 0;
	while (fgets(line, sizeof line, maps)) {
		if (strstr(line, needle)) {
			found = 1;
			break;
		}
	}
	fclose(maps);
	return found;
}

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
	size_t exe_len = opaque_size(sizeof exe - 1);
	ssize_t n = readlink("/proc/self/exe", exe, exe_len);
	if (n < 0) return 2;
	exe[n] = '\0';
	size_t exe_at_len = opaque_size(sizeof exe_at - 1);
	n = readlinkat(AT_FDCWD, "/proc/self/exe", exe_at, exe_at_len);
	if (n < 0) return 2;
	exe_at[n] = '\0';
	unsigned long execfn = getauxval(AT_EXECFN);
	printf("exe=%s\n", exe);
	printf("exe_at=%s\n", exe_at);
	printf("execfn=%s\n", execfn ? (char *)execfn : "");
	printf("argv0=%s\n", argv[0]);
	printf("arg1=%s\n", argc > 1 ? argv[1] : "");
	printf("sigstksz=%ld\n", sysconf(_SC_SIGSTKSZ));
	printf("minsigstksz=%ld\n", sysconf(_SC_MINSIGSTKSZ));
	printf("pagesize=%ld\n", sysconf(_SC_PAGESIZE));
	printf("has_anylinux=%d\n", map_contains("anylinux.so"));
	printf("has_exec_intercept=%d\n", map_contains("exec-intercept.so"));
	print_libc();
	return 0;
}
C

cat > "$tmp/parent.c" <<'C'
#define _GNU_SOURCE
#include <sched.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef _SC_MINSIGSTKSZ
#define _SC_MINSIGSTKSZ 249
#endif
#ifndef _SC_SIGSTKSZ
#define _SC_SIGSTKSZ 250
#endif

extern char **environ;

struct clone_spec {
	const char *child;
	const char *arg;
};

static int clone_exec_child(void *arg)
{
	struct clone_spec *spec = arg;
	char *args[] = { (char *)spec->child, (char *)spec->arg, NULL };
	execve(spec->child, args, environ);
	_exit(2);
}

int main(int argc, char **argv)
{
	const char *mode = argc > 1 ? argv[1] : "spawn";
	const char *child = argc > 2 ? argv[2] : "";
	const char *arg = strcmp(mode, "spawn-selfexec") == 0 ? "selfexec" : "hello";
	pid_t pid;
	char *args[] = { (char *)child, (char *)arg, NULL };
	char *custom_env[] = { (char *)"HOME=/tmp", (char *)"FOO=bar", NULL };
	int status = 0;

	printf("parent_sigstksz=%ld\n", sysconf(_SC_SIGSTKSZ));
	printf("parent_minsigstksz=%ld\n", sysconf(_SC_MINSIGSTKSZ));
	printf("parent_pagesize=%ld\n", sysconf(_SC_PAGESIZE));

	if (strcmp(mode, "small-stack") == 0) {
		long stack_size = sysconf(_SC_SIGSTKSZ);
		long page_size = sysconf(_SC_PAGESIZE);
		if (stack_size <= 0 || page_size <= 0) return 4;

		size_t page = (size_t)page_size;
		size_t stack_alloc = ((size_t)stack_size + page - 1) / page * page;
		char *mem = mmap(NULL, stack_alloc + page, PROT_READ | PROT_WRITE,
		                 MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
		if (mem == MAP_FAILED) return 4;
		if (mprotect(mem, page, PROT_NONE) != 0) return 4;

		struct clone_spec spec = { child, arg };
		char *stack_top = mem + page + stack_alloc;
		pid = clone(clone_exec_child, stack_top,
		            CLONE_VM | CLONE_VFORK | SIGCHLD, &spec);
		if (pid < 0) return 4;
	} else if (strcmp(mode, "spawn") == 0 || strcmp(mode, "spawn-selfexec") == 0) {
		int rc = posix_spawn(&pid, child, NULL, NULL, args, environ);
		if (rc != 0) return 2;
	} else if (strcmp(mode, "spawnp") == 0) {
		int rc = posix_spawnp(&pid, child, NULL, NULL, args, environ);
		if (rc != 0) return 2;
	} else if (strcmp(mode, "spawn-env") == 0) {
		int rc = posix_spawn(&pid, child, NULL, NULL, args, custom_env);
		if (rc != 0) return 2;
	} else if (strcmp(mode, "spawn-null") == 0) {
		int rc = posix_spawn(&pid, child, NULL, NULL, args, NULL);
		if (rc != 0) return 2;
	} else {
		pid = fork();
		if (pid < 0) return 2;
		if (pid == 0) {
			if (strcmp(mode, "execve") == 0)
				execve(child, args, environ);
			else if (strcmp(mode, "execle-env") == 0)
				execle(child, child, arg, NULL, custom_env);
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

baseline=$(env -i PATH="$ext:/usr/bin:/bin" HOME="$tmp" "$ext/child" hello 2>/dev/null)
base_sigstksz=$(printf '%s\n' "$baseline" | sed -n 's/^sigstksz=//p')
base_minsigstksz=$(printf '%s\n' "$baseline" | sed -n 's/^minsigstksz=//p')
base_pagesize=$(printf '%s\n' "$baseline" | sed -n 's/^pagesize=//p')
for base in "$base_sigstksz" "$base_minsigstksz" "$base_pagesize"; do
	case $base in
		''|*[!0-9]*) echo "ERROR: invalid baseline sysconf output: $baseline" >&2; exit 1 ;;
	esac
done

if command -v nm >/dev/null 2>&1; then
	if ! nm -u "$ext/child-fortified" | grep -q '__readlink_chk' ||
	   ! nm -u "$ext/child-fortified" | grep -q '__readlinkat_chk'; then
		echo 'ERROR: fortified test binary did not use __readlink*_chk' >&2
		exit 1
	fi
fi

cp "$sharun" "$app/sharun"
cp "$sharun" "$app/AppRun"
chmod +x "$app/sharun" "$app/AppRun"
ln "$app/sharun" "$app/bin/parent"
cp "$ext/parent" "$app/.bin/parent"
printf '[Desktop Entry]\nExec=parent\n' > "$app/parent.desktop"
cp "$helper" "$app/lib/sharun-preload/exec-intercept.so"
cp "$ext/child" "$outside/child-outside"
cp "$ext/child" "$app/lib/helper"

extra_libs=
have_anylinux=0
anylinux_so=${helper%/*}/anylinux.so
if [ -f "$anylinux_so" ]; then
	cp "$anylinux_so" "$app/lib/sharun-preload/anylinux.so"
	extra_libs=$anylinux_so
	have_anylinux=1
fi

libs=
for b in "$ext/child" "$ext/child-fortified" "$ext/parent" "$helper" $extra_libs; do
	if ! out=$(ldd "$b" 2>/dev/null); then
		echo "ERROR: ldd failed for $b" >&2
		exit 1
	fi
	libs="$libs
$out"
done
printf '%s\n' "$libs" |
	awk '{ for (i = 1; i <= NF; i++) if ($i ~ /^\//) print $i }' |
	sort -u |
	while IFS= read -r lib; do
		cp -L "$lib" "$app/lib/" 2>/dev/null || exit 1
	done || exit 1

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
			ANYLINUX_INTERCEPT_EXECVE_PATHS="$ext" \
			"$app/AppRun" "$mode" "$child" 2>"$tmp/err")
	else
		out=$(env -i PATH="$ext:/usr/bin:/bin" HOME="$tmp" \
			ANYLINUX_INTERCEPT_EXECVE_PATHS="$ext" \
			"$app/AppRun" "$mode" "$child" 2>"$tmp/err")
	fi
	rc=$?
	reason=
	[ $rc = 0 ] || reason="parent exited $rc: $(cat "$tmp/err")"
	[ -z "$reason" ] && ! printf '%s\n' "$out" | grep -Fqx "exe=$expected" && \
		reason="readlink /proc/self/exe wrong: $out"
	[ -z "$reason" ] && ! printf '%s\n' "$out" | grep -Fqx "exe_at=$expected" && \
		reason="readlinkat /proc/self/exe wrong: $out"
	[ -z "$reason" ] && ! printf '%s\n' "$out" | grep -Fqx "execfn=$expected" && \
		reason="AT_EXECFN wrong: $out"
	[ -z "$reason" ] && ! printf '%s\n' "$out" | grep -Fqx "argv0=$expected" && \
		reason="argv[0] wrong: $out"
	[ -z "$reason" ] && ! printf '%s\n' "$out" | grep -Fqx "arg1=$expect_arg" && \
		reason="argument lost: $out"
	[ -z "$reason" ] && ! printf '%s\n' "$out" | grep -q "^libc=$app/lib/" && \
		reason="target did not use AppImage libraries: $out"
	[ -z "$reason" ] && ! printf '%s\n' "$out" | grep -Fqx "has_exec_intercept=1" && \
		reason="exec-intercept.so was not preloaded: $out"
	if [ "$have_anylinux" = 1 ] && [ -z "$reason" ] && \
	   ! printf '%s\n' "$out" | grep -Fqx "has_anylinux=1"; then
		reason="anylinux.so was not preloaded: $out"
	fi
	for metric in parent_sigstksz parent_minsigstksz sigstksz minsigstksz; do
		[ -z "$reason" ] || break
		value=$(printf '%s\n' "$out" | sed -n "s/^$metric=//p")
		case $value in
			''|*[!0-9]*) reason="invalid $metric value: $value" ;;
			*) [ "$value" -ge 65536 ] || reason="$metric below floor: $value" ;;
		esac
	done
	for metric in parent_pagesize pagesize; do
		[ -z "$reason" ] || break
		value=$(printf '%s\n' "$out" | sed -n "s/^$metric=//p")
		[ "$value" = "$base_pagesize" ] || \
			reason="$metric changed: $value (expected $base_pagesize)"
	done
	check "$description" "$([ -z "$reason" ] && echo 0 || echo 1)" "$reason"
}

run_case 'posix_spawn absolute path is intercepted' spawn "$ext/child" hello
run_case 'posix_spawnp searches PATH and intercepts' spawnp child hello
run_case 'posix_spawn with custom env is intercepted' spawn-env "$ext/child" hello
run_case 'posix_spawn with NULL env is intercepted' spawn-null "$ext/child" hello
run_case 'execve absolute path is intercepted' execve "$ext/child" hello
run_case 'execve relative path is intercepted' execve child hello "$ext"
run_case 'execle with custom env is intercepted' execle-env "$ext/child" hello
run_case 'execvp searches PATH and intercepts' execvp child hello
run_case 'fortified readlink calls are intercepted' spawn "$ext/child-fortified" hello
run_case 'execve /proc/self/exe re-execs the target' spawn-selfexec "$ext/child" selfexec-done
run_case 'preload chain fits SIGSTKSZ child stack' small-stack "$ext/child" hello

check_not_intercepted() {
	description=$1
	paths=$2
	child=$3
	mode=$4
	case $child in
	*/*) expected=$child ;;
	*) expected=$ext/$child ;;
	esac
	if [ -n "$paths" ]; then
		out=$(env -i PATH="$ext:/usr/bin:/bin" HOME="$tmp" \
			ANYLINUX_INTERCEPT_EXECVE_PATHS="$paths" \
			"$app/AppRun" "$mode" "$child" 2>"$tmp/err")
	else
		out=$(env -i PATH="$ext:/usr/bin:/bin" HOME="$tmp" \
			"$app/AppRun" "$mode" "$child" 2>"$tmp/err")
	fi
	rc=$?
	reason=
	[ $rc = 0 ] || reason="parent exited $rc: $(cat "$tmp/err")"
	[ -z "$reason" ] && ! printf '%s\n' "$out" | grep -Fqx "exe=$expected" && \
		reason="readlink /proc/self/exe wrong: $out"
	[ -z "$reason" ] && ! printf '%s\n' "$out" | grep -Fqx "execfn=$expected" && \
		reason="AT_EXECFN wrong: $out"
	[ -z "$reason" ] && ! printf '%s\n' "$out" | grep -Fqx "argv0=$child" && \
		reason="argv[0] wrong: $out"
	[ -z "$reason" ] && printf '%s\n' "$out" | grep -q "^libc=$app/lib/" && \
		reason="non-intercepted target still used AppImage libraries: $out"
	if [ -n "$paths" ]; then
		for metric in parent_sigstksz parent_minsigstksz; do
			[ -z "$reason" ] || break
			value=$(printf '%s\n' "$out" | sed -n "s/^$metric=//p")
			case $value in
				''|*[!0-9]*) reason="invalid $metric value: $value" ;;
				*) [ "$value" -ge 65536 ] || reason="$metric below floor: $value" ;;
			esac
		done
	fi
	check "$description" "$([ -z "$reason" ] && echo 0 || echo 1)" "$reason"
}

check_not_intercepted 'target outside the list is not intercepted' \
	"$ext" "$outside/child-outside" spawn
check_not_intercepted 'target inside APPDIR is not intercepted' \
	"$app" "$app/lib/helper" spawn
check_not_intercepted 'unset ANYLINUX_INTERCEPT_EXECVE_PATHS does not intercept' \
	"" child spawnp

# With the feature disabled, forged target variables must not spoof anything.
out=$(env -i PATH="$ext:/usr/bin:/bin" HOME="$tmp" \
	SHARUN_BIN_NAME="$ext/child" _SHARUN_TARGET_EXE=/fake/path \
	LD_PRELOAD="$helper" "$ext/child" hello 2>"$tmp/err")
rc=$?
reason=
[ $rc = 0 ] || reason="child exited $rc: $(cat "$tmp/err")"
[ -z "$reason" ] && ! printf '%s\n' "$out" | grep -Fqx "exe=$ext/child" && \
	reason="feature-disabled helper spoofed readlink: $out"
[ -z "$reason" ] && ! printf '%s\n' "$out" | grep -Fqx "execfn=$ext/child" && \
	reason="feature-disabled helper spoofed AT_EXECFN: $out"
[ -z "$reason" ] && ! printf '%s\n' "$out" | grep -Fqx "argv0=$ext/child" && \
	reason="feature-disabled helper changed argv[0]: $out"
[ -z "$reason" ] && ! printf '%s\n' "$out" | grep -Fqx "arg1=hello" && \
	reason="argument lost: $out"
[ -z "$reason" ] && ! printf '%s\n' "$out" | grep -Fqx "sigstksz=$base_sigstksz" && \
	reason="feature-disabled helper changed SIGSTKSZ: $out"
[ -z "$reason" ] && ! printf '%s\n' "$out" | grep -Fqx "minsigstksz=$base_minsigstksz" && \
	reason="feature-disabled helper changed MINSIGSTKSZ: $out"
[ -z "$reason" ] && ! printf '%s\n' "$out" | grep -Fqx "pagesize=$base_pagesize" && \
	reason="feature-disabled helper changed PAGESIZE: $out"
[ -z "$reason" ] && ! printf '%s\n' "$out" | grep -Fqx "has_exec_intercept=1" && \
	reason="feature-disabled helper was not preloaded: $out"
[ -z "$reason" ] && ! printf '%s\n' "$out" | grep -Fqx "has_anylinux=0" && \
	reason="unexpected anylinux.so in standalone helper test: $out"
[ -z "$reason" ] && printf '%s\n' "$out" | grep -q "^libc=$app/lib/" && \
	reason="feature-disabled helper used AppImage libraries: $out"
check 'feature-disabled helper ignores forged target variables' \
	"$([ -z "$reason" ] && echo 0 || echo 1)" "$reason"


printf '%s of %s checks failed\n' "$failed" "$total"
[ "$failed" = 0 ]

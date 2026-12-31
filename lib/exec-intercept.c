/* exec-intercept.so — optional LD_PRELOAD helper for sharun.
 *
 * When ANYLINUX_INTERCEPT_EXECVE_PATHS contains a colon-separated list of
 * directories, exec*() and posix_spawn*() calls for 64-bit dynamic ELF
 * binaries under those directories are redirected through:
 *
 *   $SHARUN_DIR/sharun /path/to/target [args...]
 *
 * so binaries downloaded after deployment use the AppImage's bundled loader
 * and libraries. The target's /proc/self/exe and getauxval(AT_EXECFN) report
 * the real target path. The library is inert when the variable is unset.
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <dlfcn.h>
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <spawn.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdatomic.h>
#include <sys/auxv.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/xattr.h>
#include <unistd.h>

extern char **environ;

#define INTERCEPT_PATHS_ENV "ANYLINUX_INTERCEPT_EXECVE_PATHS"
#define INTERCEPT_PATHS_PREFIX INTERCEPT_PATHS_ENV "="
#define INTERCEPT_PATHS_PREFIX_LEN (sizeof(INTERCEPT_PATHS_PREFIX) - 1)

typedef int (*execve_func_t)(const char *, char *const [], char *const []);
typedef int (*execvp_func_t)(const char *, char *const []);
typedef int (*posix_spawn_func_t)(pid_t *, const char *,
		const posix_spawn_file_actions_t *, const posix_spawnattr_t *,
		char *const [], char *const []);
typedef ssize_t (*readlink_func_t)(const char *, char *, size_t);
typedef ssize_t (*readlinkat_func_t)(int, const char *, char *, size_t);
typedef ssize_t (*readlink_chk_func_t)(const char *, char *, size_t, size_t);
typedef ssize_t (*readlinkat_chk_func_t)(int, const char *, char *, size_t, size_t);

#define VISIBLE __attribute__ ((visibility ("default")))

#ifndef _SC_MINSIGSTKSZ
#define _SC_MINSIGSTKSZ 249
#endif
#ifndef _SC_SIGSTKSZ
#define _SC_SIGSTKSZ 250
#endif

#define CHILD_STACK_FLOOR 65536

static int feature_enabled;
static int feature_initialized;
static char saved_sharun_dir[PATH_MAX];
static char saved_appdir[PATH_MAX];
static char saved_target_exe[PATH_MAX];

static readlink_func_t real_readlink;
static readlinkat_func_t real_readlinkat;
static readlink_chk_func_t real_readlink_chk;
static readlinkat_chk_func_t real_readlinkat_chk;

static int path_is_under(const char *path, const char *dir) {
	size_t len = strlen(dir);
	if (len == 0) return 0;
	while (len > 1 && dir[len - 1] == '/')
		len--;
	if (len == 1 && dir[0] == '/')
		return path[0] == '/';
	return strncmp(path, dir, len) == 0 &&
	       (path[len] == '\0' || path[len] == '/');
}

static int target_matches_intercept_paths(const char *target) {
	const char *paths = getenv(INTERCEPT_PATHS_ENV);
	if (!paths || !*paths) return 0;
	char *list = strdup(paths);
	if (!list) return 0;
	int matched = 0;
	char *saveptr = NULL;
	for (char *dir = strtok_r(list, ":", &saveptr);
	     dir;
	     dir = strtok_r(NULL, ":", &saveptr)) {
		if (!*dir) continue;
		char resolved_dir[PATH_MAX];
		if (!realpath(dir, resolved_dir)) continue;
		if (path_is_under(target, resolved_dir)) {
			matched = 1;
			break;
		}
	}
	free(list);
	return matched;
}

static int host_is_big_endian(void) {
#if defined(__BYTE_ORDER__) && defined(__ORDER_BIG_ENDIAN__)
	return __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__;
#else
	return 0;
#endif
}

static uint16_t host_elf_machine(void) {
#if defined(__x86_64__)
	return EM_X86_64;
#elif defined(__aarch64__)
	return EM_AARCH64;
#elif defined(__riscv)
	return EM_RISCV;
#elif defined(__loongarch64) || defined(__loongarch__)
#ifdef EM_LOONGARCH
	return EM_LOONGARCH;
#else
	return EM_NONE;
#endif
#elif defined(__powerpc64__)
	return EM_PPC64;
#else
	return EM_NONE;
#endif
}

static int has_file_capabilities(const char *path) {
	if (getxattr(path, "security.capability", NULL, 0) >= 0)
		return 1;
	return errno != ENODATA;
}

/* Resolve stat at runtime: ppc64 (BE) glibc can expose it unversioned, which
 * the helper library symbol-floor check rejects as a non-libc reference. */
static int path_stat(const char *path, struct stat *st) {
	typedef int (*stat_func_t)(const char *, struct stat *);
	static stat_func_t real_stat;
	if (!real_stat)
		real_stat = (stat_func_t)dlsym(RTLD_NEXT, "stat");
	if (!real_stat) {
		errno = ENOSYS;
		return -1;
	}
	return real_stat(path, st);
}

static int is_dynamic_elf64(const char *path) {
	int fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0) return 0;

	int result = 0;
	unsigned char ident[EI_NIDENT];
	if (pread(fd, ident, sizeof ident, 0) != (ssize_t)sizeof ident)
		goto out;
	if (memcmp(ident, ELFMAG, SELFMAG) != 0 ||
	    ident[EI_CLASS] != ELFCLASS64)
		goto out;
	if (ident[EI_DATA] != ELFDATA2LSB && ident[EI_DATA] != ELFDATA2MSB)
		goto out;
	if ((ident[EI_DATA] == ELFDATA2MSB) != host_is_big_endian())
		goto out;

	Elf64_Ehdr ehdr;
	if (pread(fd, &ehdr, sizeof ehdr, 0) != (ssize_t)sizeof ehdr)
		goto out;
	if (ehdr.e_type != ET_EXEC && ehdr.e_type != ET_DYN)
		goto out;
	uint16_t host_machine = host_elf_machine();
	if (host_machine == EM_NONE || ehdr.e_machine != host_machine)
		goto out;
	if (ehdr.e_phentsize < sizeof(Elf64_Phdr) ||
	    ehdr.e_phoff == 0 || ehdr.e_phnum == 0)
		goto out;

	// p_type is the first field of Elf64_Phdr.
	for (uint16_t i = 0; i < ehdr.e_phnum; i++) {
		uint64_t offset = ehdr.e_phoff + (uint64_t)i * ehdr.e_phentsize;
		if (offset < ehdr.e_phoff || offset > (uint64_t)INT64_MAX)
			break;
		uint32_t type;
		if (pread(fd, &type, sizeof type, (off_t)offset) != (ssize_t)sizeof type)
			break;
		if (type == PT_INTERP) {
			result = 1;
			break;
		}
	}

out:
	close(fd);
	return result;
}

static int should_intercept_target(const char *target) {
	if (!target)
		return 0;
	if (saved_sharun_dir[0] && path_is_under(target, saved_sharun_dir))
		return 0;
	if (saved_appdir[0] && path_is_under(target, saved_appdir))
		return 0;
	if (!target_matches_intercept_paths(target))
		return 0;

	struct stat st;
	if (path_stat(target, &st) != 0 || !S_ISREG(st.st_mode))
		return 0;
	if ((st.st_mode & (S_ISUID | S_ISGID)) != 0)
		return 0;
	if (access(target, X_OK) != 0)
		return 0;
	if (has_file_capabilities(target))
		return 0;
	return is_dynamic_elf64(target);
}

static char *find_in_path(const char *filename) {
	char cs_path[PATH_MAX];
	const char *path_env = getenv("PATH");
	if (!path_env) {
		size_t n = confstr(_CS_PATH, cs_path, sizeof cs_path);
		path_env = (n > 0 && n <= sizeof cs_path) ? cs_path : "/bin:/usr/bin";
	}
	const char *p = path_env;
	for (;;) {
		const char *end = strchr(p, ':');
		size_t len = end ? (size_t)(end - p) : strlen(p);
		char candidate[PATH_MAX];
		int n;
		if (len == 0)
			n = snprintf(candidate, sizeof candidate, "./%s", filename);
		else if (len > INT_MAX)
			n = -1;
		else
			n = snprintf(candidate, sizeof candidate, "%.*s/%s",
				     (int)len, p, filename);
		struct stat st;
		if (n > 0 && (size_t)n < sizeof candidate &&
		    access(candidate, X_OK) == 0 &&
		    path_stat(candidate, &st) == 0 && S_ISREG(st.st_mode)) {
			char *resolved = realpath(candidate, NULL);
			if (resolved)
				return resolved;
		}
		if (!end) break;
		p = end + 1;
	}
	return NULL;
}

static int is_proc_self_exe(const char *pathname) {
	if (!pathname) return 0;
	if (strcmp(pathname, "/proc/self/exe") == 0 ||
	    strcmp(pathname, "/proc/thread-self/exe") == 0)
		return 1;
	char own[32];
	snprintf(own, sizeof own, "/proc/%ld/exe", (long)getpid());
	return strcmp(pathname, own) == 0;
}

static char *resolve_executable_path(const char *filename, int search_path) {
	if (!filename || !*filename)
		return NULL;
	if (feature_enabled && saved_target_exe[0] && is_proc_self_exe(filename))
		return strdup(saved_target_exe);
	if (strchr(filename, '/') || !search_path)
		return realpath(filename, NULL);
	return find_in_path(filename);
}

static int get_sharun_path(char *out, size_t out_size) {
	if (!saved_sharun_dir[0])
		return 0;
	int n = snprintf(out, out_size, "%s/sharun", saved_sharun_dir);
	if (n < 0 || (size_t)n >= out_size)
		return 0;
	return access(out, X_OK) == 0;
}

static char **build_redirect_argv(const char *sharun_path, const char *target,
                                  char *const argv[]) {
	size_t orig_argc = 0;
	if (argv) {
		while (argv[orig_argc])
			orig_argc++;
	}
	size_t trailing = orig_argc > 1 ? orig_argc - 1 : 0;
	char **new_argv = calloc(trailing + 3, sizeof(char *));
	if (!new_argv)
		return NULL;
	new_argv[0] = (char *)sharun_path;
	new_argv[1] = (char *)target;
	for (size_t i = 0; i < trailing; i++)
		new_argv[2 + i] = argv[i + 1];
	return new_argv;
}

static void free_env(char **env) {
	if (!env) return;
	for (size_t i = 0; env[i]; i++)
		free(env[i]);
	free(env);
}

/* Copy envp and make sure the target helper sees the intercept configuration
 * even when the caller supplied a custom or empty environment. */
static char **build_redirect_env(char *const envp[]) {
	const char *paths = getenv(INTERCEPT_PATHS_ENV);
	if (!paths || !*paths)
		return NULL;

	size_t count = 0;
	if (envp) {
		while (envp[count]) count++;
	}
	char **env = calloc(count + 2, sizeof(char *));
	if (!env)
		return NULL;
	size_t j = 0;
	for (size_t i = 0; envp && envp[i]; i++) {
		if (strncmp(envp[i], INTERCEPT_PATHS_PREFIX,
		            INTERCEPT_PATHS_PREFIX_LEN) == 0)
			continue;
		env[j] = strdup(envp[i]);
		if (!env[j]) {
			free_env(env);
			return NULL;
		}
		j++;
	}
	size_t paths_len = strlen(paths);
	char *entry = malloc(INTERCEPT_PATHS_PREFIX_LEN + paths_len + 1);
	if (!entry) {
		free_env(env);
		return NULL;
	}
	memcpy(entry, INTERCEPT_PATHS_PREFIX, INTERCEPT_PATHS_PREFIX_LEN);
	memcpy(entry + INTERCEPT_PATHS_PREFIX_LEN, paths, paths_len + 1);
	env[j++] = entry;
	env[j] = NULL;
	return env;
}

typedef struct {
	char *target;
	char sharun_path[PATH_MAX];
	char **argv;
} redirect_t;

static void free_redirect(redirect_t *redirect) {
	free(redirect->target);
	free(redirect->argv);
	memset(redirect, 0, sizeof *redirect);
}

static void copy_path(char *dst, size_t dst_size, const char *src) {
	if (!dst_size) return;
	size_t len = strlen(src);
	if (len >= dst_size)
		len = dst_size - 1;
	memcpy(dst, src, len);
	dst[len] = '\0';
}

typedef long (*sysconf_func_t)(int);

static _Atomic(sysconf_func_t) real_sysconf;

static int sysconf_is_sigstksz(int name) {
	return name == _SC_SIGSTKSZ || name == _SC_MINSIGSTKSZ;
}

static void init_sysconf(void) {
	if (atomic_load_explicit(&real_sysconf, memory_order_relaxed))
		return;

	sysconf_func_t real =
		(sysconf_func_t)dlsym(RTLD_NEXT, "sysconf");
	if (real)
		atomic_store_explicit(&real_sysconf, real,
		                      memory_order_release);
}

static long sysconf_floor(int name, int apply_floor) {
	int saved_errno = errno;
	sysconf_func_t real =
		atomic_load_explicit(&real_sysconf, memory_order_acquire);

	if (!real) {
		real = (sysconf_func_t)dlsym(RTLD_NEXT, "sysconf");
		if (!real) {
			if (apply_floor && sysconf_is_sigstksz(name)) {
				errno = saved_errno;
				return CHILD_STACK_FLOOR;
			}
			errno = ENOSYS;
			return -1;
		}
		atomic_store_explicit(&real_sysconf, real,
		                      memory_order_release);
	}

	long value = real(name);
	if (apply_floor && sysconf_is_sigstksz(name) &&
	    value < CHILD_STACK_FLOOR) {
		errno = saved_errno;
		return CHILD_STACK_FLOOR;
	}
	return value;
}

/* Capture the state needed by early constructors before the preload
 * constructor runs. No filesystem access here. */
static void ensure_identity(void) {
	if (feature_initialized)
		return;
	feature_initialized = 1;

	const char *paths = getenv(INTERCEPT_PATHS_ENV);
	if (!paths || !*paths)
		return;
	feature_enabled = 1;

	const char *dir = getenv("SHARUN_DIR");
	const char *appdir = getenv("APPDIR");
	if (dir && *dir)
		copy_path(saved_sharun_dir, sizeof saved_sharun_dir, dir);
	else if (appdir && *appdir)
		copy_path(saved_sharun_dir, sizeof saved_sharun_dir, appdir);
	if (appdir && *appdir)
		copy_path(saved_appdir, sizeof saved_appdir, appdir);

	// sharun sets SHARUN_BIN_NAME to the absolute target path when it runs
	// an external binary directly.
	const char *target = getenv("SHARUN_BIN_NAME");
	if (target && target[0] == '/')
		copy_path(saved_target_exe, sizeof saved_target_exe, target);
}

VISIBLE long sysconf(int name) {
	ensure_identity();
	return sysconf_floor(name, feature_enabled);
}

static int prepare_redirect(const char *filename, int search_path,
                            char *const argv[], redirect_t *redirect) {
	memset(redirect, 0, sizeof *redirect);
	ensure_identity();
	if (!feature_enabled)
		return 0;

	char *target = resolve_executable_path(filename, search_path);
	if (!target)
		return 0;
	if (!should_intercept_target(target) ||
	    !get_sharun_path(redirect->sharun_path, sizeof redirect->sharun_path)) {
		free(target);
		return 0;
	}
	redirect->target = target;
	redirect->argv = build_redirect_argv(redirect->sharun_path, target, argv);
	if (!redirect->argv) {
		free_redirect(redirect);
		return 0;
	}
	return 1;
}

__attribute__((constructor))
static void init_exec_intercept(void) {
	init_sysconf();
	real_readlink = (readlink_func_t)dlsym(RTLD_NEXT, "readlink");
	real_readlinkat = (readlinkat_func_t)dlsym(RTLD_NEXT, "readlinkat");
	real_readlink_chk = (readlink_chk_func_t)dlsym(RTLD_NEXT, "__readlink_chk");
	real_readlinkat_chk = (readlinkat_chk_func_t)dlsym(RTLD_NEXT, "__readlinkat_chk");

	ensure_identity();
	if (!feature_enabled)
		return;

	char resolved[PATH_MAX];
	if (saved_sharun_dir[0] && realpath(saved_sharun_dir, resolved))
		copy_path(saved_sharun_dir, sizeof saved_sharun_dir, resolved);
	if (saved_appdir[0] && realpath(saved_appdir, resolved))
		copy_path(saved_appdir, sizeof saved_appdir, resolved);
	if (saved_target_exe[0]) {
		if (!realpath(saved_target_exe, resolved) ||
		    !should_intercept_target(resolved))
			saved_target_exe[0] = '\0';
		else
			copy_path(saved_target_exe, sizeof saved_target_exe, resolved);
	}
}

static execve_func_t get_real_execve(void) {
	static execve_func_t real;
	if (!real)
		real = (execve_func_t)dlsym(RTLD_NEXT, "execve");
	return real;
}

static execve_func_t get_real_execvpe(void) {
	static execve_func_t real;
	if (!real)
		real = (execve_func_t)dlsym(RTLD_NEXT, "execvpe");
	return real;
}

static int exec_common(const char *filename, char *const argv[],
                       char *const envp[], int search_path,
                       execve_func_t fallback) {
	ensure_identity();
	if (feature_enabled) {
		redirect_t redirect;
		if (prepare_redirect(filename, search_path, argv, &redirect)) {
			char **redirect_env = build_redirect_env(envp);
			if (redirect_env && fallback) {
				int ret = fallback(redirect.sharun_path, redirect.argv,
				                   (char *const *)redirect_env);
				int saved_errno = errno;
				free_env(redirect_env);
				free_redirect(&redirect);
				if (ret != -1)
					return ret;
				errno = saved_errno;
			} else {
				free_env(redirect_env);
				free_redirect(&redirect);
			}
		}
	}
	if (!fallback) {
		errno = ENOSYS;
		return -1;
	}
	const char *use_filename = filename;
	if (feature_enabled && saved_target_exe[0] && is_proc_self_exe(filename))
		use_filename = saved_target_exe;
	return fallback(use_filename, argv, envp);
}

VISIBLE int execve(const char *filename, char *const argv[], char *const envp[]) {
	return exec_common(filename, argv, envp, 0, get_real_execve());
}

VISIBLE int execv(const char *filename, char *const argv[]) {
	return exec_common(filename, argv, environ, 0, get_real_execve());
}

VISIBLE int execvpe(const char *filename, char *const argv[], char *const envp[]) {
	return exec_common(filename, argv, envp, 1, get_real_execvpe());
}

static int execvp_impl(const char *filename, char *const argv[]) {
	ensure_identity();
	if (feature_enabled) {
		redirect_t redirect;
		if (prepare_redirect(filename, 1, argv, &redirect)) {
			char **redirect_env = build_redirect_env(environ);
			if (redirect_env) {
				execve_func_t real = get_real_execve();
				int ret = -1;
				int saved_errno = errno;
				if (real) {
					ret = real(redirect.sharun_path, redirect.argv,
					           (char *const *)redirect_env);
					saved_errno = errno;
				}
				free_env(redirect_env);
				free_redirect(&redirect);
				if (ret != -1)
					return ret;
				errno = saved_errno;
			} else {
				free_redirect(&redirect);
			}
		}
	}

	static execvp_func_t real_execvp;
	if (!real_execvp)
		real_execvp = (execvp_func_t)dlsym(RTLD_NEXT, "execvp");
	if (!real_execvp) {
		errno = ENOSYS;
		return -1;
	}
	const char *use_filename = filename;
	if (feature_enabled && saved_target_exe[0] && is_proc_self_exe(filename))
		use_filename = saved_target_exe;
	return real_execvp(use_filename, argv);
}

VISIBLE int execvp(const char *filename, char *const argv[]) {
	return execvp_impl(filename, argv);
}

static char **collect_argv(const char *arg, va_list ap, char *const **envp) {
	size_t count = 0;
	va_list copy;
	va_copy(copy, ap);
	for (const char *a = arg; a; a = va_arg(copy, char *))
		count++;
	va_end(copy);

	char **argv = malloc((count + 1) * sizeof(char *));
	if (!argv)
		return NULL;
	size_t i = 0;
	for (const char *a = arg; a; a = va_arg(ap, char *))
		argv[i++] = (char *)a;
	argv[i] = NULL;
	if (envp)
		*envp = va_arg(ap, char *const *);
	return argv;
}

VISIBLE int execl(const char *path, const char *arg, ...) {
	va_list ap;
	va_start(ap, arg);
	char **argv = collect_argv(arg, ap, NULL);
	va_end(ap);
	if (!argv) {
		errno = ENOMEM;
		return -1;
	}
	int ret = exec_common(path, argv, environ, 0, get_real_execve());
	int saved_errno = errno;
	free(argv);
	errno = saved_errno;
	return ret;
}

VISIBLE int execle(const char *path, const char *arg, ...) {
	va_list ap;
	va_start(ap, arg);
	char *const *envp = NULL;
	char **argv = collect_argv(arg, ap, &envp);
	va_end(ap);
	if (!argv) {
		errno = ENOMEM;
		return -1;
	}
	int ret = exec_common(path, argv, (char *const *)envp, 0, get_real_execve());
	int saved_errno = errno;
	free(argv);
	errno = saved_errno;
	return ret;
}

VISIBLE int execlp(const char *file, const char *arg, ...) {
	va_list ap;
	va_start(ap, arg);
	char **argv = collect_argv(arg, ap, NULL);
	va_end(ap);
	if (!argv) {
		errno = ENOMEM;
		return -1;
	}
	int ret = execvp_impl(file, argv);
	int saved_errno = errno;
	free(argv);
	errno = saved_errno;
	return ret;
}

static int spawn_common(posix_spawn_func_t fn, pid_t *pid, const char *path,
                        const posix_spawn_file_actions_t *file_actions,
                        const posix_spawnattr_t *attrp,
                        char *const argv[], char *const envp[],
                        int search_path) {
	if (!fn)
		return ENOSYS;
	ensure_identity();

	// File actions can change the child's working directory; only resolve
	// absolute paths in the parent when they are present.
	int allow_intercept = file_actions == NULL || (path && path[0] == '/');
	if (allow_intercept) {
		redirect_t redirect;
		if (prepare_redirect(path, search_path, argv, &redirect)) {
			char **redirect_env = build_redirect_env(envp);
			if (redirect_env) {
				int ret = fn(pid, redirect.sharun_path, file_actions, attrp,
				             redirect.argv, redirect_env);
				int saved_errno = errno;
				free_env(redirect_env);
				free_redirect(&redirect);
				if (ret == 0)
					return 0;
				errno = saved_errno;
			} else {
				free_redirect(&redirect);
			}
		}
	}

	const char *use_path = path;
	if (feature_enabled && saved_target_exe[0] && is_proc_self_exe(path))
		use_path = saved_target_exe;
	return fn(pid, use_path, file_actions, attrp, argv, envp);
}

VISIBLE int posix_spawn(pid_t *pid, const char *path,
		const posix_spawn_file_actions_t *file_actions,
		const posix_spawnattr_t *attrp, char *const argv[],
		char *const envp[]) {
	posix_spawn_func_t real = (posix_spawn_func_t)dlsym(RTLD_NEXT, "posix_spawn");
	return spawn_common(real, pid, path, file_actions, attrp, argv, envp, 0);
}

VISIBLE int posix_spawnp(pid_t *pid, const char *file,
		const posix_spawn_file_actions_t *file_actions,
		const posix_spawnattr_t *attrp, char *const argv[],
		char *const envp[]) {
	posix_spawn_func_t real = (posix_spawn_func_t)dlsym(RTLD_NEXT, "posix_spawnp");
	return spawn_common(real, pid, file, file_actions, attrp, argv, envp, 1);
}

static ssize_t fake_target_readlink(char *buf, size_t bufsiz) {
	if (bufsiz == 0) {
		errno = EINVAL;
		return -1;
	}
	if (!buf) {
		errno = EFAULT;
		return -1;
	}
	size_t len = strlen(saved_target_exe);
	size_t copy_len = len < bufsiz ? len : bufsiz;
	memcpy(buf, saved_target_exe, copy_len);
	return (ssize_t)copy_len;
}

VISIBLE ssize_t readlink(const char *pathname, char *buf, size_t bufsiz) {
	ensure_identity();
	if (feature_enabled && saved_target_exe[0] && is_proc_self_exe(pathname))
		return fake_target_readlink(buf, bufsiz);
	if (!real_readlink)
		real_readlink = (readlink_func_t)dlsym(RTLD_NEXT, "readlink");
	if (!real_readlink) {
		errno = ENOSYS;
		return -1;
	}
	return real_readlink(pathname, buf, bufsiz);
}

VISIBLE ssize_t readlinkat(int dirfd, const char *pathname, char *buf, size_t bufsiz) {
	ensure_identity();
	if (feature_enabled && saved_target_exe[0] && is_proc_self_exe(pathname))
		return fake_target_readlink(buf, bufsiz);
	if (!real_readlinkat)
		real_readlinkat = (readlinkat_func_t)dlsym(RTLD_NEXT, "readlinkat");
	if (!real_readlinkat) {
		errno = ENOSYS;
		return -1;
	}
	return real_readlinkat(dirfd, pathname, buf, bufsiz);
}

VISIBLE ssize_t __readlink_chk(const char *pathname, char *buf,
		size_t bufsiz, size_t buflen) {
	ensure_identity();
	if (feature_enabled && saved_target_exe[0] &&
	    is_proc_self_exe(pathname) && bufsiz <= buflen)
		return fake_target_readlink(buf, bufsiz);
	if (!real_readlink_chk)
		real_readlink_chk = (readlink_chk_func_t)dlsym(RTLD_NEXT, "__readlink_chk");
	if (!real_readlink_chk) {
		errno = ENOSYS;
		return -1;
	}
	return real_readlink_chk(pathname, buf, bufsiz, buflen);
}

VISIBLE ssize_t __readlinkat_chk(int dirfd, const char *pathname, char *buf,
		size_t bufsiz, size_t buflen) {
	ensure_identity();
	if (feature_enabled && saved_target_exe[0] &&
	    is_proc_self_exe(pathname) && bufsiz <= buflen)
		return fake_target_readlink(buf, bufsiz);
	if (!real_readlinkat_chk)
		real_readlinkat_chk = (readlinkat_chk_func_t)dlsym(RTLD_NEXT, "__readlinkat_chk");
	if (!real_readlinkat_chk) {
		errno = ENOSYS;
		return -1;
	}
	return real_readlinkat_chk(dirfd, pathname, buf, bufsiz, buflen);
}

VISIBLE unsigned long getauxval(unsigned long type) {
	typedef unsigned long (*getauxval_func_t)(unsigned long);
	static getauxval_func_t real;
	ensure_identity();
	if (!real)
		real = (getauxval_func_t)dlsym(RTLD_NEXT, "getauxval");
	if (type == AT_EXECFN && feature_enabled && saved_target_exe[0])
		return (unsigned long)saved_target_exe;
	return real ? real(type) : 0;
}

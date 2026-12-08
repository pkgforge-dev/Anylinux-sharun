/* Modified version of
 * https://github.com/darealshinji/linuxdeploy-plugin-checkrt/blob/master/exec.c
 * Unsets known variables that cause issues rather than restoring to parent enviroment
 * One issue with restoring to the parent enviroment is that it unset variables set by
 * terminal emulators like TERM which need to be preserved in the child shell
 *
 * This library also fixes a common issue when appimage portable home, config, etc
 * mode is used, where for example the HOME var from the portable .home dir would
 * be inherited by other processes launched by the appimage in portable mode
 * causing them to start using the fake .home dir instead of the real home
 *
 * It also offers the option to change argv0 of the running binary
 *
 * It also offers the ability to block specific libraries from being loaded via dlopen
 * by setting ANYLINUX_DO_NOT_LOAD_LIBS to a colon-separated list of glob patterns
 *
 * It also overrides __nss_configure_lookup to prevent glibc from dlopening
 * nss libs that are not bundled in the AppImage
 *
 * It also overrides bindtextdomain calls to /usr/share/locale to TEXTDOMAINDIR
 * which sharun automatically sets to our bundled locale dir
 *
 * It also makes sure $APPDIR/bin is always present in PATH, since apps
 * may clear their own environ before executing a helper binary
 *
 * It also makes getauxval(AT_EXECFN) agree with /proc/self/exe for libQt6Core
 * only. ld.so rewrites AT_EXECFN to the program it was asked to load
 * (shared/bin/<app>), while /proc/self/exe is the bin/<app> hardlink of sharun
*/

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <dlfcn.h>
#include <fnmatch.h>
#include <limits.h>
#include <locale.h>
#include <spawn.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/types.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>

typedef int (*execve_func_t)(const char *filename, char *const argv[], char *const envp[]);
typedef int (*posix_spawn_func_t)(pid_t *pid, const char *path,
		const posix_spawn_file_actions_t *file_actions,
		const posix_spawnattr_t *attrp, char *const argv[],
		char *const envp[]);
typedef void *(*dlopen_func_t)(const char *filename, int flags);

#define VISIBLE __attribute__ ((visibility ("default")))

// print to stderr when ANYLINUX_LIB_DEBUG=1
static int appimage_exec_debug_enabled(void) {
	const char *v = getenv("ANYLINUX_LIB_DEBUG");
	return v && strcmp(v, "1") == 0;
}

#define DEBUG_PRINT(...) do \
	if (appimage_exec_debug_enabled()) \
		fprintf(stderr, " [anylinux.so] >> " __VA_ARGS__); \
	while (0)

// Some apps remove APPDIR from the environment of the helpers they start,
// the OpenCode desktop app does this for its sidecar server, and that
// sidecar later starts the user's shell. SHARUN_DIR is set by sharun for
// every process it launches and points to the same directory, so use it
// when APPDIR is missing, otherwise the environment is never cleaned and
// host programs get the bundled libc through LD_LIBRARY_PATH
static const char *get_appdir(void) {
	const char *appdir = getenv("APPDIR");
	if (appdir && *appdir)
		return appdir;

	appdir = getenv("SHARUN_DIR");
	if (appdir && *appdir)
		return appdir;

	return NULL;
}

// Override the name of the running program
__attribute__((constructor))
static void spoof_argv0(int argc, char **argv) {
	const char *new_argv0 = getenv("OVERRIDE_ARGV0");
	if (new_argv0 && *new_argv0) {
		DEBUG_PRINT("Overriding argv[0] from '%s' to '%s'\n", argv[0], new_argv0);
		argv[0] = (char *)new_argv0;
		unsetenv("OVERRIDE_ARGV0");
	}
}

// Capture APPDIR and PATH at load time (before this process clears its own
// environ). Programs may call clearenv() + set specific vars before execvpe,
// which strips PATH. Without PATH the executable lookup falls back to
// glibc's _CS_PATH (/bin:/usr/bin), skipping AppImage bin dirs and failing.
// Since _CS_PATH is an intra-libcall it can't be overridden via LD_PRELOAD,
// we save both here and construct a PATH with APPDIR/bin first at exec time.
static char saved_appdir[PATH_MAX] = "";
static char saved_path[PATH_MAX] = "";

__attribute__((constructor))
static void capture_appdir_and_path(void) {
	const char *a = get_appdir();
	if (a)
		strncpy(saved_appdir, a, sizeof(saved_appdir) - 1);
	const char *p = getenv("PATH");
	if (p)
		strncpy(saved_path, p, sizeof(saved_path) - 1);
}

// Fix host locale issues; mirrors the locale-check logic previously in AppRun-generic
__attribute__((constructor))
static void init_locale(void) {
	if (setlocale(LC_ALL, "")) {
		DEBUG_PRINT("Host locale is valid\n");
		return;
	}
	DEBUG_PRINT("Host locale is broken; attempting to fix\n");

	// Check setting LOCPATH to /usr/share/locale first
	// see: https://github.com/pkgforge-dev/Anylinux-AppImages/issues/615#issuecomment-4533427173
	setenv("LOCPATH", "/usr/share/locale", 1);
	if (setlocale(LC_ALL, "")) {
		DEBUG_PRINT("Locale fixed via LOCPATH to /usr/share/locale\n");
		return;
	}

	// set LOCPATH to our bundled locales
	const char *appdir = get_appdir();
	if (appdir) {
		char lcdir[PATH_MAX];
		snprintf(lcdir, sizeof(lcdir), "%s/shared/lib/locale", appdir);
		setenv("LOCPATH", lcdir, 1);
		if (setlocale(LC_ALL, "")) {
			DEBUG_PRINT("Locale fixed via LOCPATH to bundled locales\n");
			return;
		}
	}

	// Fallback chain: try progressively simpler locales
	const char *fallbacks[] = { "en_US.UTF-8", "C.UTF-8", "C", NULL };
	const char **fb;
	for (fb = fallbacks; *fb; fb++) {
		DEBUG_PRINT("Trying LC_ALL=%s\n", *fb);
		setenv("LC_ALL", *fb, 1);
		if (setlocale(LC_ALL, "")) {
			DEBUG_PRINT("Locale fixed via fallback to LC_ALL=%s\n", *fb);
			return;
		}
	}

	// Should never reach here since "C" always works, but be safe
	DEBUG_PRINT("All locale fallbacks exhausted, this is impossible!\n");
}

// Redirect bindtextdomain calls to our locale, TEXTDOMAINDIR is set by sharun
// We only do it for calls that point to /usr/share/locale, some apps may have
// additional locales in in different locations, in those cases we do not intercept
typedef char *(*bindtextdomain_t)(const char *, const char *);
static bindtextdomain_t real_bindtextdomain;
static const char *override_textdomaindir;

__attribute__((constructor))
static void init_bindtextdomain_override(void) {
	real_bindtextdomain = (bindtextdomain_t)dlsym(RTLD_NEXT, "bindtextdomain");
	override_textdomaindir = getenv("TEXTDOMAINDIR");
}

VISIBLE char *bindtextdomain(const char *domainname, const char *dirname) {
	const char *use_dir = dirname;
	if (dirname && strcmp(dirname, "/usr/share/locale") == 0) {
		if (override_textdomaindir && *override_textdomaindir) {
			use_dir = override_textdomaindir;
			DEBUG_PRINT("Overriding bindtextdomain call to %s -> %s\n", dirname, use_dir);
		}
	}
	// Also override any dirs that start with /tmp since quick-sharun
	// will patch hardcoded paths from /usr/share to /tmp/XXXXX
	else if (dirname && strncmp(dirname, "/tmp", 4) == 0) {
		if (override_textdomaindir && *override_textdomaindir) {
			use_dir = override_textdomaindir;
			DEBUG_PRINT("Overriding bindtextdomain call to (%s) -> %s\n", dirname, use_dir);
		}
	}
	return real_bindtextdomain ? real_bindtextdomain(domainname, use_dir) : NULL;
}

// Check if a library should be blocked from loading via dlopen
static int should_block_library(const char *filename) {
	if (!filename) return 0;

	const char *blocklist = getenv("ANYLINUX_DO_NOT_LOAD_LIBS");
	if (!blocklist || !*blocklist) return 0;

	// Extract the basename from the filename for matching
	const char *basename = strrchr(filename, '/');
	basename = basename ? basename + 1 : filename;

	// Make a mutable copy of the blocklist to tokenize
	char *list_copy = strdup(blocklist);
	if (!list_copy) return 0;

	int blocked = 0;
	char *saveptr = NULL;
	char *token = strtok_r(list_copy, ":", &saveptr);
	while (token) {
		// Skip empty tokens (e.g. from "lib1::lib2")
		if (*token) {
			// Match against both the full path and the basename
			if (fnmatch(token, basename, 0) == 0 || fnmatch(token, filename, 0) == 0) {
				blocked = 1;
				break;
			}
		}
		token = strtok_r(NULL, ":", &saveptr);
	}

	free(list_copy);
	return blocked;
}

// problematic vars to check
static const char* vars_to_unset[] = {
	"ALSA_CONFIG_PATH",
	"BABL_PATH",
	"__EGL_VENDOR_LIBRARY_DIRS",
	"__EGL_VENDOR_LIBRARY_FILENAMES",
	"FOLKS_BACKEND_PATH",
	"FREI0R_PATH",
	"GBM_BACKENDS_PATH",
	"GCONV_PATH",
	"GDK_PIXBUF_MODULEDIR",
	"GDK_PIXBUF_MODULE_FILE",
	"GEGL_PATH",
	"GIO_MODULE_DIR",
	"GI_TYPELIB_PATH",
	"GSETTINGS_SCHEMA_DIR",
	"GS_LIB",
	"GST_PLUGIN_PATH",
	"GST_PLUGIN_SCANNER",
	"GST_PLUGIN_SYSTEM_PATH",
	"GST_PLUGIN_SYSTEM_PATH_1_0",
	"GTK_DATA_PREFIX",
	"GTK_EXE_PREFIX",
	"GTK_IM_MODULE_FILE",
	"GTK_PATH",
	"IMLIB2_FILTER_PATH",
	"IMLIB2_LOADER_PATH",
	"JACK_DRIVER_DIR",
	"LADSPA_PATH",
	"LD_LIBRARY_PATH",
	"LD_PRELOAD",
	"LIBDECOR_PLUGIN_DIR",
	"LIBGL_DRIVERS_PATH",
	"LIBHEIF_PLUGIN_PATH",
	"LIBVA_DRIVERS_PATH",
	"LOCPATH",
	"MAGIC",
	"MAGICK_CODER_FILTER_PATH",
	"MAGICK_CODER_MODULE_PATH",
	"MAGICK_CONFIGURE_PATH",
	"MAGICK_HOME",
	"MLT_PRESETS_PATH",
	"MLT_PROFILES_PATH",
	"MLT_REPOSITORY",
	"OPENSSL_CONF",
	"PATH_MAPPING",
	"PATH_MAPPING_EXCLUDE",
	"PERLLIB",
	"PEAS_PLUGIN_LOADERS_DIR",
	"PIPEWIRE_CONFIG_DIR",
	"PIPEWIRE_MODULE_DIR",
	"PYTHONHOME",
	"QT_PLUGIN_PATH",
	"SPA_PLUGIN_DIR",
	"TCL_LIBRARY",
	"TEXTDOMAINDIR",
	"TK_LIBRARY",
	"TZDIR",
	"VK_DRIVER_FILES",
	"WEBKIT_EXEC_PATH",
	"WEBKIT_INJECTED_BUNDLE_PATH",
	"QT_XKB_CONFIG_ROOT",
	"XKB_CONFIG_ROOT",
	"XTABLES_LIBDIR",
	NULL
};

static int replace_env_var(char **entry, const char *name, const char *value) {
	size_t name_len = strlen(name);
	if (strncmp(*entry, name, name_len) != 0 || (*entry)[name_len] != '=')
		return 0;

	size_t value_len = strlen(value);
	char *new_entry = malloc(name_len + value_len + 2);
	if (!new_entry)
		return 0;

	memcpy(new_entry, name, name_len);
	new_entry[name_len] = '=';
	memcpy(new_entry + name_len + 1, value, value_len + 1);

	free(*entry);
	*entry = new_entry;
	DEBUG_PRINT("Restored %s to %s\n", name, value);
	return 1;
}

static void restore_env_dirs(char **env) {
	const char *names[] = {
		"XDG_DATA_HOME",
		"XDG_CONFIG_HOME",
		"XDG_CACHE_HOME",
		"HOME",
	};
	const char *values[] = {
		getenv("REAL_XDG_DATA_HOME"),
		getenv("REAL_XDG_CONFIG_HOME"),
		getenv("REAL_XDG_CACHE_HOME"),
		getenv("REAL_HOME"),
	};
	size_t count = sizeof(names) / sizeof(names[0]);

	// AppRun.lib sets XDG_CACHE_HOME to a dedicated location. HOST_XDG_CACHE_HOME
	// is the value from before that, which is what child processes should use.
	const char *host_cache = getenv("HOST_XDG_CACHE_HOME");
	if (host_cache && *host_cache)
		values[2] = host_cache;

	for (size_t i = 0; env[i]; i++) {
		for (size_t j = 0; j < count; j++) {
			if (values[j] && *values[j] &&
			    replace_env_var(&env[i], names[j], values[j]))
				break;
		}
	}
}

static char* const* create_cleaned_env(char* const* original_env) {
	const char *appdir = get_appdir();
	if (!appdir) {
		DEBUG_PRINT("APPDIR and SHARUN_DIR are empty or NOT set!\n");
		return original_env;
	}
	DEBUG_PRINT("AppDir is: %s\n", appdir);

	size_t env_count = 0;
	while (original_env[env_count] != NULL)
		env_count++;

	char** new_env = calloc(env_count + 1, sizeof(char*));
	size_t new_env_index = 0;

	for (size_t i = 0; i < env_count; i++) {
		int should_copy = 1;
		// check if this is a variable we should potentially unset
		for (const char** var = vars_to_unset; *var != NULL; var++) {
			size_t var_len = strlen(*var);
			if (strncmp(original_env[i], *var, var_len) == 0 && original_env[i][var_len] == '=') {
				const char* value = original_env[i] + var_len + 1;
				// unset if the value contains APPDIR
				if (strstr(value, appdir) != NULL) {
					DEBUG_PRINT("Unset %s (value: %s)\n", *var, value);
					should_copy = 0;
					break;
				}
				// Also unset LD_PRELOAD if it contains anylinux.so
				// since this variable can contain the lib name only without APPDIR path
				if (strcmp(*var, "LD_PRELOAD") == 0 &&
				    strstr(value, "anylinux.so") != NULL) {
					DEBUG_PRINT("Unset LD_PRELOAD containing anylinux.so (value: %s)\n", value);
					should_copy = 0;
					break;
				}
			}
		}
		if (should_copy) {
			new_env[new_env_index] = strdup(original_env[i]);
			new_env_index++;
		}
	}

	new_env[new_env_index] = NULL;
	// envp may not be environ, so restore the values directly in the child env
	restore_env_dirs(new_env);
	DEBUG_PRINT("Child environment has %zu variables (Parent %zu)\n", new_env_index, env_count);
	return new_env;
}

static void env_free(char* const *env) {
	if (!env) return;
	for (size_t i = 0; env[i] != NULL; i++)
		free(env[i]);
	free((char**)env);
}

static int is_external_process(const char *filename) {
	const char *appdir = get_appdir();
	if (!appdir) {
		DEBUG_PRINT("APPDIR and SHARUN_DIR are empty or not set; treating %s as internal process\n", filename);
		return 0;
	}

	size_t appdir_len = strlen(appdir);
	while (appdir_len > 1 && appdir[appdir_len - 1] == '/')
		appdir_len--;

	int external = strncmp(filename, appdir, appdir_len) != 0 ||
	               (filename[appdir_len] != '\0' && filename[appdir_len] != '/');
	DEBUG_PRINT("Process '%s' is %s (APPDIR=%s)\n", filename, external ? "EXTERNAL" : "INTERNAL", appdir);
	return external;
}

static int spawn_common(posix_spawn_func_t fn,
						const char *path, pid_t *pid,
						const posix_spawn_file_actions_t *file_actions,
						const posix_spawnattr_t *attrp,
						char *const argv[], char *const envp[])
{
	char *fullpath = canonicalize_file_name(path);

	// posix_spawn(3) may be called with a NULL envp, which means an empty
	// environment; there is nothing to clean in that case
	if (!envp) {
		int ret = fn(pid, path, file_actions, attrp, argv, NULL);
		free(fullpath);
		return ret;
	}

	const char *path_to_check = fullpath ? fullpath : path;

	char *const *env = envp;
	if (is_external_process(path_to_check)) {
		DEBUG_PRINT("External process detected; cleaning environment\n");

		env = create_cleaned_env(envp);

		if (!env) {
			DEBUG_PRINT("Error creating cleaned environment; using original env\n");
			env = envp;
		}
	}

	int ret = fn(pid, path, file_actions, attrp, argv, env);

	if (env != envp)
		env_free(env);
	free(fullpath);

	return ret;
}

static int exec_common(execve_func_t function, const char *filename, char* const argv[], char* const envp[], int explicit_env) {
	DEBUG_PRINT("Preparing to exec: %s\n", filename);

	char *fullpath = canonicalize_file_name(filename);
	DEBUG_PRINT("canonicalize file: %s -> %s\n", filename, fullpath ? fullpath : "(null)");

	// always unset LD_DEBUG to child processes to help when
	// troubleshooting with APPIMAGE_DEBUG=1
	unsetenv("LD_DEBUG");

	// remove problematic variables
	char* const *env = envp;
	const char* path_to_check = fullpath ? fullpath : filename;
	if (envp) {
		if (is_external_process(path_to_check)) {
			DEBUG_PRINT("External process detected; cleaning environment\n");

			env = create_cleaned_env(envp);
			if (!env) {
				DEBUG_PRINT("Error creating cleaned environment; using original env\n");
				env = envp;
			}
		} else {
			const char *basename = strrchr(filename, '/');
			basename = basename ? basename + 1 : filename;
			if (strcmp(basename, "xdg-open") == 0 || strcmp(basename, "gio-launch-desktop") == 0) {
				DEBUG_PRINT("Internal process detected (%s); cleaning environment anyway since this is needed\n", basename);

				env = create_cleaned_env(envp);
				if (!env) {
					DEBUG_PRINT("Error creating cleaned environment; using original env\n");
					env = envp;
				}
			} else
				DEBUG_PRINT("Internal process; leaving environment unchanged\n");
		}
	}

	// Ensure PATH is always present at exec time. Process may have already cleared environ.
	// glibc's execvpe(3) reads PATH via getenv() from the current process's environ,
	// NOT from the envp parameter — so injecting into envp is not enough. We must also
	// setenv() in the current process so that the fallback PATH search works correctly.
	// A NULL envp passed explicitly to execve()/execvpe()/execle() is a request for an
	// empty environment and is kept empty. For the environ-based wrappers (execv,
	// execvp, execl, execlp), a NULL envp just means the process cleared environ, so
	// the child gets a minimal environment with PATH for wrappers in $APPDIR/bin.
	int has_path = 0;
	if (env) {
		for (size_t i = 0; env[i]; i++) {
			if (strncmp(env[i], "PATH=", 5) == 0 && env[i][5] != '\0') {
				has_path = 1;
				break;
			}
		}
	}
	if (!has_path && saved_appdir[0]) {
		char path_buf[sizeof(saved_appdir) + sizeof(saved_path) + 10];
		snprintf(path_buf, sizeof(path_buf),
			 "PATH=%s/bin:%s", saved_appdir,
			 saved_path[0] ? saved_path : "/usr/bin:/bin");

		// Inject into envp array for execve(2) (which reads from envp)
		if (env) {
			size_t count = 0;
			while (env[count]) count++;

			char **new_env = calloc(count + 2, sizeof(char*));
			if (new_env) {
				for (size_t i = 0; i < count; i++)
					new_env[i] = strdup(env[i]);

				new_env[count] = strdup(path_buf);
				new_env[count + 1] = NULL;

				if (env != envp)
					env_free(env);
				env = (char* const *)new_env;
			}
		} else if (!explicit_env) {
			char **new_env = calloc(2, sizeof(char*));
			if (new_env) {
				new_env[0] = strdup(path_buf);
				new_env[1] = NULL;
				env = (char* const *)new_env;
			}
		}

		// Also set into environ so glibc's getenv("PATH") inside execvpe finds it
		setenv("PATH", path_buf + 5, 1);
		DEBUG_PRINT("Restored PATH to include APPDIR/bin\n");
	}

	DEBUG_PRINT("Calling exec for %s\n", filename);
	int ret = function(filename, argv, env);

	if (ret == -1) DEBUG_PRINT("Underlying exec returned -1, errno=%d (%s)\n", errno, strerror(errno));
	if (fullpath && fullpath != filename) free(fullpath);
	if (env != envp) env_free(env);

	return ret;
}

static int execve_common(const char *filename, char *const argv[], char *const envp[], int explicit_env) {
	execve_func_t execve_orig = dlsym(RTLD_NEXT, "execve");
	if (!execve_orig) {
		DEBUG_PRINT("Error getting original execve symbol: %s\n", dlerror());
		errno = ENOSYS;
		return -1;
	}
	return exec_common(execve_orig, filename, argv, envp, explicit_env);
}

VISIBLE int execve(const char *filename, char *const argv[], char *const envp[]) {
	DEBUG_PRINT("execve call hijacked: %s\n", filename);
	return execve_common(filename, argv, envp, 1);
}

VISIBLE int execv(const char *filename, char *const argv[]) {
	DEBUG_PRINT("execv call hijacked: %s\n", filename);
	return execve_common(filename, argv, environ, 0);
}

// build the argv array of the execl family from the varargs, if envp is not
// NULL it receives the environment that follows the terminating NULL. It has
// to be read here because va_list is passed by value on most ABIs and the
// caller's copy is not advanced by this function.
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
	DEBUG_PRINT("execl call hijacked: %s\n", path);
	va_list ap;
	va_start(ap, arg);
	char **argv = collect_argv(arg, ap, NULL);
	va_end(ap);

	if (!argv) {
		errno = ENOMEM;
		return -1;
	}

	int ret = execv(path, (char *const *)argv);
	int saved_errno = errno;
	free(argv);
	errno = saved_errno;
	return ret;
}

VISIBLE int execle(const char *path, const char *arg, ...) {
	DEBUG_PRINT("execle call hijacked: %s\n", path);
	va_list ap;
	va_start(ap, arg);
	char *const *envp = NULL;
	char **argv = collect_argv(arg, ap, &envp);
	va_end(ap);

	if (!argv) {
		errno = ENOMEM;
		return -1;
	}

	int ret = execve(path, (char *const *)argv, envp);
	int saved_errno = errno;
	free(argv);
	errno = saved_errno;
	return ret;
}

static int execvpe_common(const char *filename, char *const argv[], char *const envp[], int explicit_env) {
	execve_func_t execvpe_orig = dlsym(RTLD_NEXT, "execvpe");
	if (!execvpe_orig) {
		DEBUG_PRINT("Error getting original execvpe symbol: %s\n", dlerror());
		errno = ENOSYS;
		return -1;
	}
	return exec_common(execvpe_orig, filename, argv, envp, explicit_env);
}

VISIBLE int execvpe(const char *filename, char *const argv[], char *const envp[]) {
	DEBUG_PRINT("execvpe hijacked: %s\n", filename);
	return execvpe_common(filename, argv, envp, 1);
}

VISIBLE int execvp(const char *filename, char *const argv[]) {
	DEBUG_PRINT("execvp hijacked: %s\n", filename);
	return execvpe_common(filename, argv, environ, 0);
}

VISIBLE int execlp(const char *file, const char *arg, ...) {
	DEBUG_PRINT("execlp call hijacked: %s\n", file);
	va_list ap;
	va_start(ap, arg);
	char **argv = collect_argv(arg, ap, NULL);
	va_end(ap);

	if (!argv) {
		errno = ENOMEM;
		return -1;
	}

	int ret = execvp(file, (char *const *)argv);
	int saved_errno = errno;
	free(argv);
	errno = saved_errno;
	return ret;
}

VISIBLE int posix_spawn(pid_t *pid, const char *path,
		const posix_spawn_file_actions_t *file_actions,
		const posix_spawnattr_t *attrp, char *const argv[],
		char *const envp[]) {
	DEBUG_PRINT("posix_spawn call hijacked: %s\n", path);
	posix_spawn_func_t fn = dlsym(RTLD_NEXT, "posix_spawn");
	if (!fn)
		return ENOSYS;

	return spawn_common(fn, path, pid, file_actions, attrp, argv, envp);
}

VISIBLE int posix_spawnp(pid_t *pid, const char *file,
		const posix_spawn_file_actions_t *file_actions,
		const posix_spawnattr_t *attrp, char *const argv[],
		char *const envp[]) {
	DEBUG_PRINT("posix_spawnp call hijacked: %s\n", file);
	posix_spawn_func_t fn = dlsym(RTLD_NEXT, "posix_spawnp");
	if (!fn)
		return ENOSYS;

	return spawn_common(fn, file, pid, file_actions, attrp, argv, envp);
}

// Force NSS to only use the modules we bundle. Without this, glibc reads the
// host /etc/nsswitch.conf at runtime and may try to dlopen NSS modules
// (libnss_mdns4_minimal.so.2) that are not in the AppImage causing crashes.
//
// Use "files" for user/group/shadow lookups and "files dns" for host resolution.
// These correspond to libnss_files.so and libnss_dns.so, bundled by glibc deployment.
__attribute__((constructor(101)))
static void init_nssfix(void) {
	typedef int (*nss_configure_fn)(const char *, const char *);

	nss_configure_fn nss_configure_lookup = (nss_configure_fn)dlsym(RTLD_DEFAULT, "__nss_configure_lookup");

	if (!nss_configure_lookup) {
		DEBUG_PRINT("nssfix: __nss_configure_lookup not found, skipping\n");
		return;
	}

	static const struct {
		const char *dbname;
		const char *service_line;
	} nss_overrides[] = {
		{ "aliases",    "files" },
		{ "ethers",     "files" },
		{ "group",      "files" },
		{ "gshadow",    "files" },
		{ "hosts",      "files dns" },
		{ "initgroups", "files" },
		{ "netgroup",   "files" },
		{ "networks",   "files" },
		{ "passwd",     "files" },
		{ "protocols",  "files" },
		{ "publickey",  "files" },
		{ "rpc",        "files" },
		{ "services",   "files" },
		{ "shadow",     "files" },
		{ NULL, NULL }
	};

	for (size_t i = 0; nss_overrides[i].dbname; i++) {
		int rc = nss_configure_lookup(
			nss_overrides[i].dbname,
			nss_overrides[i].service_line);
		if (rc != 0) {
			DEBUG_PRINT("nssfix: \"%s\" -> \"%s\" FAILED\n",
				    nss_overrides[i].dbname,
				    nss_overrides[i].service_line);
		}
	}
	DEBUG_PRINT("nssfix: Ignoring host nsswitch.conf, using only files+dns\n");
}

// Intercept dlopen to block loading of specific libraries
VISIBLE void *dlopen(const char *filename, int flags) {
	dlopen_func_t dlopen_orig = dlsym(RTLD_NEXT, "dlopen");
	if (!dlopen_orig) {
		DEBUG_PRINT("Error getting original dlopen symbol: %s\n", dlerror());
		return NULL;
	}

	// NULL filename means the caller wants a handle to the main program
	if (filename && should_block_library(filename)) {
		DEBUG_PRINT("Blocked dlopen of '%s' (matched ANYLINUX_DO_NOT_LOAD_LIBS)\n", filename);
		// We must make dlerror() return a proper error string after returning NULL
		// If dlerror() returns NULL here the caller will segfault on the string format.
		// Trigger a real dlopen failure so the dynamic linker sets the error state.
		(void)dlopen_orig("/anylinux_blocked_lib_that_does_not_exist.so", RTLD_NOW);
		return NULL;
	}

	DEBUG_PRINT("dlopen pass-through: %s\n", filename ? filename : "(NULL)");
	return dlopen_orig(filename, flags);
}

// AT_EXECFN is set by ld.so to the real binary in shared/bin, but
// /proc/self/exe is the sharun hardlink in bin. Qt 6.12+ reads AT_EXECFN
// before /proc/self/exe, so only callers inside libQt6Core see the bin
// path. Every other caller keeps the real value.
static char execfn_path[PATH_MAX];
static int execfn_ready;

__attribute__((constructor))
static void init_execfn(void) {
	ssize_t n = readlink("/proc/self/exe", execfn_path, sizeof(execfn_path) - 1);
	if (n > 0 && execfn_path[0] == '/') {
		execfn_path[n] = '\0';
		execfn_ready = 1;
	}
}

static int caller_is_qt6core(void *addr) {
	Dl_info info;
	if (!dladdr(addr, &info) || !info.dli_fname)
		return 0;
	const char *base = strrchr(info.dli_fname, '/');
	base = base ? base + 1 : info.dli_fname;
	return strncmp(base, "libQt6Core.so", 13) == 0;
}

VISIBLE unsigned long getauxval(unsigned long type) {
	typedef unsigned long (*getauxval_func_t)(unsigned long);
	static getauxval_func_t getauxval_orig;
	if (!getauxval_orig)
		getauxval_orig = (getauxval_func_t)dlsym(RTLD_NEXT, "getauxval");
	if (type == AT_EXECFN && execfn_ready &&
	    caller_is_qt6core(__builtin_return_address(0)))
		return (unsigned long)execfn_path;
	return getauxval_orig ? getauxval_orig(type) : 0;
}

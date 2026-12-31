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
 *
 * It can also intercept exec of 64-bit dynamic ELF binaries under directories listed
 * in ANYLINUX_INTERCEPT_EXECVE_PATHS and run them through sharun, so binaries
 * downloaded after deployment use the AppImage's bundled loader and libraries.
 * For intercepted targets, readlink()/readlinkat() on /proc/self/exe and
 * getauxval(AT_EXECFN) report the real binary, and argv[0] is preserved.
*/

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <dlfcn.h>
#include <elf.h>
#include <fnmatch.h>
#include <limits.h>
#include <locale.h>
#include <spawn.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/xattr.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>

typedef int (*execve_func_t)(const char *filename, char *const argv[], char *const envp[]);
typedef int (*posix_spawn_func_t)(pid_t *pid, const char *path,
		const posix_spawn_file_actions_t *file_actions,
		const posix_spawnattr_t *attrp, char *const argv[],
		char *const envp[]);
typedef void *(*dlopen_func_t)(const char *filename, int flags);
typedef ssize_t (*readlink_func_t)(const char *, char *, size_t);
typedef ssize_t (*readlinkat_func_t)(int, const char *, char *, size_t);
typedef ssize_t (*readlink_chk_func_t)(const char *, char *, size_t, size_t);
typedef ssize_t (*readlinkat_chk_func_t)(int, const char *, char *, size_t, size_t);

#define VISIBLE __attribute__ ((visibility ("default")))

/* Internal markers set on intercepted targets. They let readlink("/proc/self/exe")
 * and getauxval(AT_EXECFN) report the real target instead of sharun, and let
 * sharun preserve the caller's argv[0]. They are consumed at load time. */
#define TARGET_EXE_ENV "_SHARUN_TARGET_EXE"
#define TARGET_EXE_PREFIX TARGET_EXE_ENV "="
#define TARGET_EXE_PREFIX_LEN (sizeof(TARGET_EXE_PREFIX) - 1)
#define TARGET_ARGV0_ENV "_SHARUN_TARGET_ARGV0"
#define TARGET_ARGV0_PREFIX TARGET_ARGV0_ENV "="
#define TARGET_ARGV0_PREFIX_LEN (sizeof(TARGET_ARGV0_PREFIX) - 1)

#define INTERCEPT_PATHS_ENV "ANYLINUX_INTERCEPT_EXECVE_PATHS"
#define INTERCEPT_PATHS_PREFIX INTERCEPT_PATHS_ENV "="
#define INTERCEPT_PATHS_PREFIX_LEN (sizeof(INTERCEPT_PATHS_PREFIX) - 1)

extern char **environ;

static const char *intercept_exec_paths(void) {
	const char *paths = getenv(INTERCEPT_PATHS_ENV);
	return (paths && *paths) ? paths : NULL;
}

static int is_internal_env_entry(const char *entry);

// print to stderr when ANYLINUX_LIB_DEBUG=1
static int appimage_exec_debug_enabled(void) {
	const char *v = getenv("ANYLINUX_LIB_DEBUG");
	return v && strcmp(v, "1") == 0;
}

#define DEBUG_PRINT(...) do \
	if (appimage_exec_debug_enabled()) \
		fprintf(stderr, " [anylinux.so] >> " __VA_ARGS__); \
	while (0)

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
static char saved_appdir_real[PATH_MAX] = "";
static char saved_path[PATH_MAX] = "";
static char saved_sharun_dir[PATH_MAX] = "";
static char target_exe[PATH_MAX] = "";

static readlink_func_t real_readlink;
static readlinkat_func_t real_readlinkat;
static readlink_chk_func_t real_readlink_chk;
static readlinkat_chk_func_t real_readlinkat_chk;

__attribute__((constructor(101)))
static void resolve_readlink_functions(void) {
	real_readlink = (readlink_func_t)dlsym(RTLD_NEXT, "readlink");
	real_readlinkat = (readlinkat_func_t)dlsym(RTLD_NEXT, "readlinkat");
	real_readlink_chk = (readlink_chk_func_t)dlsym(RTLD_NEXT, "__readlink_chk");
	real_readlinkat_chk = (readlinkat_chk_func_t)dlsym(RTLD_NEXT, "__readlinkat_chk");
}

static void erase_env_entry(char *entry) {
	if (entry) memset(entry, 0, strlen(entry));
}

// Capture values at load time, before the app can modify or clear environ.
__attribute__((constructor))
static void capture_process_environment(void) {
	const char *a = getenv("APPDIR");
	if (a) {
		strncpy(saved_appdir, a, sizeof(saved_appdir) - 1);
		saved_appdir[sizeof(saved_appdir) - 1] = '\0';
	}
	const char *p = getenv("PATH");
	if (p) {
		strncpy(saved_path, p, sizeof(saved_path) - 1);
		saved_path[sizeof(saved_path) - 1] = '\0';
	}

	if (!intercept_exec_paths())
		return;

	if (a && *a && !realpath(a, saved_appdir_real)) {
		strncpy(saved_appdir_real, a, sizeof(saved_appdir_real) - 1);
		saved_appdir_real[sizeof(saved_appdir_real) - 1] = '\0';
	}
	const char *s = getenv("SHARUN_DIR");
	if (!s || !*s)
		s = a;
	if (s && *s && !realpath(s, saved_sharun_dir)) {
		// fall back to the raw value if the directory cannot be resolved
		strncpy(saved_sharun_dir, s, sizeof(saved_sharun_dir) - 1);
		saved_sharun_dir[sizeof(saved_sharun_dir) - 1] = '\0';
	}

	// The target identity is only needed once; capture it and remove the
	// markers so they cannot leak into children or be changed later.
	char *target_entry = NULL;
	char *argv0_entry = NULL;
	for (char **entry = environ; entry && *entry; entry++) {
		if (strncmp(*entry, TARGET_EXE_PREFIX, TARGET_EXE_PREFIX_LEN) == 0)
			target_entry = *entry;
		else if (strncmp(*entry, TARGET_ARGV0_PREFIX, TARGET_ARGV0_PREFIX_LEN) == 0)
			argv0_entry = *entry;
	}
	const char *target = getenv(TARGET_EXE_ENV);
	if (target && *target) {
		strncpy(target_exe, target, sizeof(target_exe) - 1);
		target_exe[sizeof(target_exe) - 1] = '\0';
	}
	unsetenv(TARGET_EXE_ENV);
	unsetenv(TARGET_ARGV0_ENV);
	// Also clear the original strings so /proc/self/environ does not expose them.
	erase_env_entry(target_entry);
	erase_env_entry(argv0_entry);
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
	const char *appdir = getenv("APPDIR");
	if (appdir && *appdir) {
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

static int is_internal_env_entry(const char *entry) {
	if (!entry) return 0;
	return strncmp(entry, TARGET_EXE_PREFIX, TARGET_EXE_PREFIX_LEN) == 0 ||
	       strncmp(entry, TARGET_ARGV0_PREFIX, TARGET_ARGV0_PREFIX_LEN) == 0;
}

static void env_free(char* const *env);

static char *make_env_entry(const char *prefix, size_t prefix_len, const char *value) {
	size_t value_len = strlen(value);
	char *entry = malloc(prefix_len + value_len + 1);
	if (!entry) return NULL;
	memcpy(entry, prefix, prefix_len);
	memcpy(entry + prefix_len, value, value_len + 1);
	return entry;
}

static int append_env_entry(char **env, size_t *index,
                            const char *prefix, size_t prefix_len,
                            const char *value) {
	char *entry = make_env_entry(prefix, prefix_len, value);
	if (!entry) return 0;
	env[(*index)++] = entry;
	return 1;
}

/* Copy env and set the internal markers for an intercepted target. Keep the
 * interception paths and APPDIR available to anylinux in the target even when
 * the caller supplied a custom environment. env may be NULL. */
static char **create_redirect_env(char *const *env, const char *target,
                                  const char *argv0) {
	size_t count = 0;
	if (env) {
		while (env[count]) count++;
	}
	char **copy = calloc(count + 5, sizeof(char*));
	if (!copy) return NULL;
	size_t j = 0;
	int has_intercept_paths = 0;
	int has_appdir = 0;
	for (size_t i = 0; env && env[i]; i++) {
		if (is_internal_env_entry(env[i]))
			continue;
		if (strncmp(env[i], INTERCEPT_PATHS_PREFIX,
		            INTERCEPT_PATHS_PREFIX_LEN) == 0)
			has_intercept_paths = 1;
		else if (strncmp(env[i], "APPDIR=", 7) == 0)
			has_appdir = 1;
		copy[j] = strdup(env[i]);
		if (!copy[j]) {
			env_free(copy);
			return NULL;
		}
		j++;
	}
	const char *paths = intercept_exec_paths();
	if (!has_intercept_paths && paths &&
	    !append_env_entry(copy, &j, INTERCEPT_PATHS_PREFIX,
	                      INTERCEPT_PATHS_PREFIX_LEN, paths)) {
		env_free(copy);
		return NULL;
	}
	if (!has_appdir && saved_appdir[0] &&
	    !append_env_entry(copy, &j, "APPDIR=", 7, saved_appdir)) {
		env_free(copy);
		return NULL;
	}
	if (!append_env_entry(copy, &j, TARGET_EXE_PREFIX,
	                      TARGET_EXE_PREFIX_LEN, target)) {
		env_free(copy);
		return NULL;
	}
	if (argv0 && !append_env_entry(copy, &j, TARGET_ARGV0_PREFIX,
	                               TARGET_ARGV0_PREFIX_LEN, argv0)) {
		env_free(copy);
		return NULL;
	}
	copy[j] = NULL;
	return copy;
}

static char* const* create_cleaned_env(char* const* original_env) {
	const char *appdir = getenv("APPDIR");
	if (!appdir || !*appdir) {
		DEBUG_PRINT("APPDIR is empty or NOT set!\n");
		return original_env;
	}
	DEBUG_PRINT("APPDIR is set: %s\n", appdir);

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

static int is_external_process(const char *filename) {
	const char *appdir = getenv("APPDIR");
	if (!appdir || !*appdir) {
		DEBUG_PRINT("APPDIR is empty or not set; treating %s as internal process\n", filename);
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

/* ─────────────────── intercept external execs ─────────────────── */

static int target_matches_intercept_paths(const char *target) {
	const char *paths = intercept_exec_paths();
	if (!paths) return 0;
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

static int is_sharun_internal_target(const char *target) {
	if (saved_appdir[0] && path_is_under(target, saved_appdir))
		return 1;
	if (saved_appdir_real[0] && path_is_under(target, saved_appdir_real))
		return 1;
	if (saved_sharun_dir[0] && path_is_under(target, saved_sharun_dir))
		return 1;
	return 0;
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
	return getxattr(path, "security.capability", NULL, 0) >= 0;
}

static int is_dynamic_elf(const char *path) {
	int fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0) return 0;

	int result = 0;
	unsigned char ident[EI_NIDENT];
	if (pread(fd, ident, sizeof ident, 0) != (ssize_t)sizeof ident)
		goto out;
	if (memcmp(ident, ELFMAG, SELFMAG) != 0)
		goto out;
	if (ident[EI_CLASS] != ELFCLASS64)
		goto out;
	if (ident[EI_DATA] != ELFDATA2LSB && ident[EI_DATA] != ELFDATA2MSB)
		goto out;
	if ((ident[EI_DATA] == ELFDATA2MSB) != host_is_big_endian())
		goto out;

	Elf64_Ehdr ehdr;
	if (pread(fd, &ehdr, sizeof ehdr, 0) != (ssize_t)sizeof ehdr)
		goto out;
	uint64_t phoff = ehdr.e_phoff;
	uint16_t phentsize = ehdr.e_phentsize;
	uint16_t phnum = ehdr.e_phnum;
	uint16_t machine = ehdr.e_machine;
	uint16_t e_type = ehdr.e_type;
	if (phentsize < sizeof(Elf64_Phdr))
		goto out;
	if (e_type != ET_EXEC && e_type != ET_DYN)
		goto out;
	uint16_t host_machine = host_elf_machine();
	if (host_machine == EM_NONE || machine != host_machine)
		goto out;
	if (phoff == 0 || phnum == 0)
		goto out;

	// p_type is the first field of both Elf32_Phdr and Elf64_Phdr.
	for (uint16_t i = 0; i < phnum; i++) {
		uint64_t offset = phoff + (uint64_t)i * phentsize;
		if (offset < phoff || offset > (uint64_t)INT64_MAX)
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
	if (!target || !intercept_exec_paths())
		return 0;
	if (is_sharun_internal_target(target))
		return 0;
	if (!target_matches_intercept_paths(target))
		return 0;

	struct stat st;
	if (stat(target, &st) != 0 || !S_ISREG(st.st_mode))
		return 0;
	if (st.st_mode & (S_ISUID | S_ISGID))
		return 0;
	if (access(target, X_OK) != 0)
		return 0;
	if (has_file_capabilities(target))
		return 0;
	return is_dynamic_elf(target);
}

static char *find_in_path(const char *filename) {
	const char *path_env = getenv("PATH");
	if (!path_env)
		path_env = "/bin:/usr/bin";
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
		    stat(candidate, &st) == 0 && S_ISREG(st.st_mode)) {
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
	if (is_proc_self_exe(filename)) {
		if (!target_exe[0])
			return NULL;
		return strdup(target_exe);
	}
	if (strchr(filename, '/') || !search_path)
		return realpath(filename, NULL);
	return find_in_path(filename);
}

static char *get_sharun_path(void) {
	const char *dir = saved_sharun_dir[0] ? saved_sharun_dir : saved_appdir;
	if (!dir || !*dir)
		return NULL;
	char *path = malloc(strlen(dir) + sizeof("/sharun"));
	if (!path)
		return NULL;
	sprintf(path, "%s/sharun", dir);
	if (access(path, X_OK) != 0) {
		free(path);
		return NULL;
	}
	return path;
}

static char **build_redirect_argv(const char *sharun_path, const char *target,
                                  char *const argv[]) {
	size_t orig_argc = 0;
	if (argv) {
		while (argv[orig_argc])
			orig_argc++;
	}
	size_t trailing = orig_argc > 1 ? orig_argc - 1 : 0;
	char **new_argv = calloc(trailing + 3, sizeof(char*));
	if (!new_argv)
		return NULL;
	new_argv[0] = (char*)sharun_path;
	new_argv[1] = (char*)target;
	for (size_t i = 0; i < trailing; i++)
		new_argv[2 + i] = argv[i + 1];
	return new_argv;
}

typedef struct {
	char *target;
	char *sharun_path;
	char **argv;
	char **env;
} intercept_redirect_t;

static void free_intercept_redirect(intercept_redirect_t *redirect) {
	free(redirect->target);
	free(redirect->sharun_path);
	free(redirect->argv);
	env_free(redirect->env);
	memset(redirect, 0, sizeof *redirect);
}

static int prepare_intercept_redirect(const char *filename, int search_path,
                                      char *const argv[], char *const env[],
                                      intercept_redirect_t *redirect) {
	memset(redirect, 0, sizeof *redirect);
	if (!intercept_exec_paths())
		return 0;

	char *target = resolve_executable_path(filename, search_path);
	if (!target)
		return 0;
	if (!should_intercept_target(target)) {
		free(target);
		return 0;
	}
	redirect->sharun_path = get_sharun_path();
	if (!redirect->sharun_path) {
		free(target);
		return 0;
	}

	redirect->target = target;
	redirect->argv = build_redirect_argv(redirect->sharun_path, target, argv);
	const char *argv0 = (argv && argv[0]) ? argv[0] : NULL;
	redirect->env = create_redirect_env(env, target, argv0);
	if (!redirect->argv || !redirect->env) {
		free_intercept_redirect(redirect);
		return 0;
	}
	return 1;
}

static int spawn_common(posix_spawn_func_t fn,
						const char *path, pid_t *pid,
						const posix_spawn_file_actions_t *file_actions,
						const posix_spawnattr_t *attrp,
						char *const argv[], char *const envp[],
						int search_path)
{
	char *fullpath = canonicalize_file_name(path);

	char *const *env = envp;
	if (envp) {
		const char *path_to_check = fullpath ? fullpath : path;
		if (is_external_process(path_to_check)) {
			DEBUG_PRINT("External process detected; cleaning environment\n");

			env = create_cleaned_env(envp);

			if (!env) {
				DEBUG_PRINT("Error creating cleaned environment; using original env\n");
				env = envp;
			}
		}
	}

	// File actions can change the child's working directory, so only resolve
	// absolute paths in the parent when they are present.
	int allow_intercept = file_actions == NULL ||
	                      (path && path[0] == '/');
	intercept_redirect_t redirect;
	if (allow_intercept &&
	    prepare_intercept_redirect(path, search_path, argv, env, &redirect)) {
		DEBUG_PRINT("Intercepting spawn of %s through %s\n",
			    redirect.target, redirect.sharun_path);
		int ret = fn(pid, redirect.sharun_path, file_actions, attrp,
			     redirect.argv, redirect.env);
		if (ret == 0) {
			free_intercept_redirect(&redirect);
			if (env != envp)
				env_free(env);
			free(fullpath);
			return 0;
		}
		DEBUG_PRINT("Intercepted spawn failed (%d); falling back\n", ret);
		free_intercept_redirect(&redirect);
	}

	const char *spawn_path = path;
	if (target_exe[0] && is_proc_self_exe(path))
		spawn_path = target_exe;

	// posix_spawn(3) may be called with a NULL envp, which means an empty
	// environment; there is nothing to clean in that case
	int ret = fn(pid, spawn_path, file_actions, attrp, argv, env);

	if (env != envp)
		env_free(env);
	free(fullpath);

	return ret;
}

static int exec_common(execve_func_t function, const char *filename, char* const argv[], char* const envp[], int explicit_env, int search_path) {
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

	intercept_redirect_t redirect;
	if (prepare_intercept_redirect(filename, search_path, argv, env, &redirect)) {
		DEBUG_PRINT("Intercepting exec of %s through %s\n",
			    redirect.target, redirect.sharun_path);
		(void)function(redirect.sharun_path, redirect.argv, redirect.env);
		DEBUG_PRINT("Intercepted exec failed (%s); falling back\n",
			    strerror(errno));
		free_intercept_redirect(&redirect);
	}

	const char *exec_filename = filename;
	if (target_exe[0] && is_proc_self_exe(filename))
		exec_filename = target_exe;
	DEBUG_PRINT("Calling exec for %s\n", exec_filename);
	int ret = function(exec_filename, argv, env);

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
	return exec_common(execve_orig, filename, argv, envp, explicit_env, 0);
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
	return exec_common(execvpe_orig, filename, argv, envp, explicit_env, 1);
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

	return spawn_common(fn, path, pid, file_actions, attrp, argv, envp, 0);
}

VISIBLE int posix_spawnp(pid_t *pid, const char *file,
		const posix_spawn_file_actions_t *file_actions,
		const posix_spawnattr_t *attrp, char *const argv[],
		char *const envp[]) {
	DEBUG_PRINT("posix_spawnp call hijacked: %s\n", file);
	posix_spawn_func_t fn = dlsym(RTLD_NEXT, "posix_spawnp");
	if (!fn)
		return ENOSYS;

	return spawn_common(fn, file, pid, file_actions, attrp, argv, envp, 1);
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

static ssize_t fake_target_readlink(char *buf, size_t bufsiz) {
	if (bufsiz == 0) {
		errno = EINVAL;
		return -1;
	}
	if (!buf) {
		errno = EFAULT;
		return -1;
	}
	size_t len = strlen(target_exe);
	size_t copy_len = len < bufsiz ? len : bufsiz;
	memcpy(buf, target_exe, copy_len);
	return (ssize_t)copy_len;
}

// Intercepted targets are run through sharun, so the kernel reports sharun or
// the bundled loader as /proc/self/exe. Report the real target path instead.
VISIBLE ssize_t readlink(const char *pathname, char *buf, size_t bufsiz) {
	if (target_exe[0] && is_proc_self_exe(pathname)) {
		ssize_t ret = fake_target_readlink(buf, bufsiz);
		if (ret >= 0)
			DEBUG_PRINT("Faking readlink(%s) -> %s\n", pathname, target_exe);
		return ret;
	}

	readlink_func_t real = real_readlink;
	if (!real)
		real = (readlink_func_t)dlsym(RTLD_NEXT, "readlink");
	if (!real) {
		errno = ENOSYS;
		return -1;
	}
	return real(pathname, buf, bufsiz);
}

VISIBLE ssize_t readlinkat(int dirfd, const char *pathname, char *buf, size_t bufsiz) {
	if (target_exe[0] && is_proc_self_exe(pathname)) {
		ssize_t ret = fake_target_readlink(buf, bufsiz);
		if (ret >= 0)
			DEBUG_PRINT("Faking readlinkat(%s) -> %s\n", pathname, target_exe);
		return ret;
	}

	readlinkat_func_t real = real_readlinkat;
	if (!real)
		real = (readlinkat_func_t)dlsym(RTLD_NEXT, "readlinkat");
	if (!real) {
		errno = ENOSYS;
		return -1;
	}
	return real(dirfd, pathname, buf, bufsiz);
}

VISIBLE ssize_t __readlink_chk(const char *pathname, char *buf,
		size_t bufsiz, size_t buflen) {
	if (target_exe[0] && is_proc_self_exe(pathname) && bufsiz <= buflen) {
		ssize_t ret = fake_target_readlink(buf, bufsiz);
		if (ret >= 0)
			DEBUG_PRINT("Faking readlink(%s) -> %s\n", pathname, target_exe);
		return ret;
	}

	readlink_chk_func_t real = real_readlink_chk;
	if (!real)
		real = (readlink_chk_func_t)dlsym(RTLD_NEXT, "__readlink_chk");
	if (!real) {
		errno = ENOSYS;
		return -1;
	}
	return real(pathname, buf, bufsiz, buflen);
}

VISIBLE ssize_t __readlinkat_chk(int dirfd, const char *pathname, char *buf,
		size_t bufsiz, size_t buflen) {
	if (target_exe[0] && is_proc_self_exe(pathname) && bufsiz <= buflen) {
		ssize_t ret = fake_target_readlink(buf, bufsiz);
		if (ret >= 0)
			DEBUG_PRINT("Faking readlinkat(%s) -> %s\n", pathname, target_exe);
		return ret;
	}

	readlinkat_chk_func_t real = real_readlinkat_chk;
	if (!real)
		real = (readlinkat_chk_func_t)dlsym(RTLD_NEXT, "__readlinkat_chk");
	if (!real) {
		errno = ENOSYS;
		return -1;
	}
	return real(dirfd, pathname, buf, bufsiz, buflen);
}

// AT_EXECFN is set by ld.so to the real binary in shared/bin, but
// /proc/self/exe is the sharun hardlink in bin. Qt 6.12+ reads AT_EXECFN
// before /proc/self/exe, so only callers inside libQt6Core see the bin
// path. Every other caller keeps the real value. Intercepted targets report
// their real path to every caller.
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
	if (type == AT_EXECFN) {
		if (target_exe[0])
			return (unsigned long)target_exe;
		if (execfn_ready && caller_is_qt6core(__builtin_return_address(0)))
			return (unsigned long)execfn_path;
	}
	return getauxval_orig ? getauxval_orig(type) : 0;
}

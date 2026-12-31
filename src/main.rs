use std::{
	env,
	str::FromStr,
	path::{Path, PathBuf},
	ffi::{CStr, CString},
	process::{Command, exit},
	os::unix::{fs::PermissionsExt, process::CommandExt},
};

mod utils;
mod abi_note;
mod apprun;
mod gio_launch_desktop;
mod bwrap_wrapper;
mod set_appdir_env;
use old_linux_kernel_compat_layer as kernel_compat;
use utils::*;


const SHARUN_NAME: &str = env!("CARGO_PKG_NAME");

/// Internal-only flag used by the kernel-compat no_new_privs/execve probe. It
/// is intentionally long so it cannot collide with an application argument.
const SHARUN_NNP_PROBE_FLAG: &str =
	"--sharun-internal-probe-execve-after-no-new-privs";

const INTERCEPT_PATHS_ENV: &str = "ANYLINUX_INTERCEPT_EXECVE_PATHS";
const TARGET_EXE_ENV: &str = "_SHARUN_TARGET_EXE";
const TARGET_ARGV0_ENV: &str = "_SHARUN_TARGET_ARGV0";

/// Read and remove a marker passed by anylinux, overwriting its original
/// environment string so it cannot show up in /proc/self/environ.
fn consume_internal_env(key: &str) -> Option<String> {
	let ckey = CString::new(key).ok()?;
	unsafe {
		let value_ptr = nix::libc::getenv(ckey.as_ptr());
		if value_ptr.is_null() {
			return None
		}
		let len = nix::libc::strlen(value_ptr);
		let value = CStr::from_ptr(value_ptr).to_str().ok().map(str::to_owned);
		let entry_ptr = (value_ptr as *mut u8).sub(key.len() + 1);
		env::remove_var(key);
		std::ptr::write_bytes(entry_ptr, 0, key.len() + 1 + len);
		value
	}
}


fn print_usage() {
	println!("[ {} ]

[ Usage ]: {SHARUN_NAME} [OPTIONS] [EXEC ARGS]...",
	env!("CARGO_PKG_DESCRIPTION"));
	println!("
[ Arguments ]:
	[EXEC ARGS]...              Command line arguments for execution

[ Options ]:");
	println!("    -g,  --gen-lib-path         Generate a lib.path file
	-v,  --version              Print version
	-h,  --help                 Print help

[ Environments ]:
	SHARUN_WORKING_DIR=/path       Specifies the path to the working directory
	SHARUN_ALLOW_SYS_VKICD=1       Enables breaking system vulkan/icd.d for vulkan loader
	                               Set to 0 to only use the bundled vulkan icds
	SHARUN_ALLOW_LD_PRELOAD=1      Enables breaking LD_PRELOAD env variable
	SHARUN_ALLOW_QT_PLUGIN_PATH=1  Enables breaking QT_PLUGIN_PATH env variable
	SHARUN_NO_NVIDIA_EGL_PRIME=1   Disables NVIDIA EGL prime logic
	SHARUN_PRINTENV=1              Print environment variables to stderr
	SHARUN_LDNAME=ld.so            Specifies the name of the interpreter
	SHARUN_OLD_KERNEL_COMPAT=1     Enable compatibility layer that allows
	                                applications to run on ancient kernels
	                                (x86_64 down to 2.6.0, aarch64 down to 3.11);
	                                set to 0 to disable, default is automatic
	                                on kernels older than 4.0 or when statx is missing
	                                (on kernels without seccomp-bpf every syscall is
	                                traced, which is slow; seccomp mode sets
	                                no_new_privs, so setuid helpers cannot gain
	                                privileges)
	SHARUN_EXTRA_LIBRARY_PATH      Extra library directories with highest priority
	SHARUN_FALLBACK_LIBRARY_PATH   Fallback library directories with lowest priority
	SHARUN_MESA_PATH=/path         External mesa install dir (with lib/ and share/)
	                                to source graphics env vars and libraries from
	                                DO NOT SET THIS VARIABLE TO '/usr'!
	                                It needs to be set a directory that contains
	                                a mesa installation only, no other libraries!
	SHARUN_DIR                     Sharun directory");
}

fn main() {
	kernel_compat::init(kernel_compat::Config {
		env_enable: "SHARUN_OLD_KERNEL_COMPAT",
		env_enable_fallback: Some("OLD_KERNEL_COMPAT"),
		env_debug: "SHARUN_OLD_KERNEL_COMPAT_DEBUG",
		env_debug_fallback: Some("OLD_KERNEL_COMPAT_DEBUG"),
		env_debug_all: "SHARUN_OLD_KERNEL_COMPAT_DEBUG_ALL",
		env_debug_all_fallback: Some("OLD_KERNEL_COMPAT_DEBUG_ALL"),
		log_prefix: "[sharun]",
		nnp_probe_flag: SHARUN_NNP_PROBE_FLAG,
	});
	kernel_compat::exit_if_internal_probe();

	let mut exec_args: Vec<String> = env::args().collect();

	// Internal markers passed by anylinux when it intercepts an external exec.
	// Only honor them when the interception feature is configured, and consume
	// them so they are not inherited by the target.
	let intercept_enabled = env::var(INTERCEPT_PATHS_ENV)
		.is_ok_and(|paths| !paths.is_empty());
	let (target_exe, target_argv0) = if intercept_enabled {
		(consume_internal_env(TARGET_EXE_ENV),
		 consume_internal_env(TARGET_ARGV0_ENV))
	} else {
		(None, None)
	};

	let sharun = env::current_exe().unwrap_or_else(|err|{
		eprintln!("Failed to get sharun path: {err}");
		exit(1)
	});

	// SHARUN_DIR is honored when it holds an executable sharun and AppRun.
	// Running as AppRun never honors it, it is always set from where this
	// AppRun is, so a SHARUN_DIR inherited from another AppImage cannot leak in
	// the name comes from /proc/self/exe, argv[0] can be changed by the caller
	let exe_file_name = sharun.file_name();
	let is_apprun = exe_file_name.is_some_and(|name| name == "AppRun");

	let mut sharun_dir = String::new();
	if !is_apprun {
		sharun_dir = realpath(&get_env_var("SHARUN_DIR"));
	}

	let honor_sharun_dir = !sharun_dir.is_empty() &&
		is_sharun_dir(Path::new(&sharun_dir));

	if !honor_sharun_dir
	{
		sharun_dir = sharun.parent().unwrap_or_else(||{
			eprintln!("Failed to get sharun parrent dir!");
			exit(1)
		}).to_str().unwrap_or_default().to_string();
		let lower_dir = &format!("{sharun_dir}/../");
		if basename(&sharun_dir) == "bin" &&
			is_sharun_root(Path::new(lower_dir)) {
			sharun_dir = realpath(lower_dir)
		}
		env::set_var("SHARUN_DIR", &sharun_dir)
	}

	let bin_dir = &format!("{sharun_dir}/bin");
	let shared_dir = &format!("{sharun_dir}/shared");
	let shared_bin = &format!("{shared_dir}/bin");
	let dot_bin = &format!("{sharun_dir}/.bin");
	let lib = format!("{sharun_dir}/lib");
	let lib32 = format!("{sharun_dir}/lib32");

	// argv[0] is only what the application gets as its own argv[0]. What to
	// run comes from the name of this executable (/proc/self/exe), argv[0]
	// can be changed by the caller and must not stop sharun from starting
	let arg0 = PathBuf::from(exec_args.remove(0));
	let arg0_name = arg0.file_name().unwrap_or_default().to_str().unwrap_or_default();
	let arg0_dir_canonical = PathBuf::from(dirname(arg0.to_str().unwrap_or_default())).canonicalize();
	let arg0_dir = match arg0_dir_canonical {
		Ok(dir) => dir,
		Err(_) => which(arg0_name)
			.and_then(|path| path.parent().map(|dir| dir.to_path_buf()))
			.unwrap_or_else(|| PathBuf::from(&bin_dir)),
	};
	let mut arg0_path = arg0_dir.join(arg0_name);

	let mut bin_name = sharun.file_name().unwrap_or_default().to_string_lossy().to_string();
	drop(arg0_dir);

	if bin_name == SHARUN_NAME {
		if !exec_args.is_empty() {
			match exec_args[0].as_str() {
				"-v" | "--version" => {
					println!("Anylinux-sharun {}", env!("CARGO_PKG_VERSION"));
					return
				}
				"-h" | "--help" => {
					print_usage();
					return
				}
				"-g" | "--gen-lib-path" => {
					for library_path in [lib, lib32] {
						if Path::new(&library_path).exists() {
							let lib_path_file = &format!("{library_path}/lib.path");
							gen_library_path(&library_path, lib_path_file)
						}
					}
					return
				}
				_ => {
					bin_name = exec_args.remove(0);
					let bin_path = PathBuf::from(bin_dir).join(&bin_name);
					if let Ok(bin_full_path) = bin_path.canonicalize() {
						if is_exe(&bin_full_path) {
							add_to_env("PATH", bin_dir);
							match is_script(&bin_path) {
								Ok(true) => {
									if let Err(err) = exec_script(&bin_path, &exec_args) {
										eprintln!("Error executing script: {err}");
										exit(1);
									}
								}
								Ok(false) if is_hardlink(&sharun, &bin_full_path) => {
									let err = Command::new(&bin_path)
										.args(exec_args)
										.exec();
									eprintln!("Error executing file {:?}: {err}", &bin_path);
									exit(1)
								}
								Ok(false) => {
									bin_name = bin_full_path.to_string_lossy().to_string();
									arg0_path = bin_full_path.clone()
								}
								Err(err) => {
									eprintln!("Error reading file {:?}: {err}", &bin_path);
									exit(1)
								}
							}
						}
					}
				}
			}
		} else {
			eprintln!("Specify the executable from: '{bin_dir}'");
			if let Ok(dir) = Path::new(bin_dir).read_dir() {
				for bin in dir.flatten() {
					if is_exe(&bin.path()) {
						println!("{}", bin.file_name().to_str().unwrap_or_default())
					}
				}
			}
			exit(1)
		}
	} else if bin_name == "AppRun" {
		if kernel_compat::enabled() {
			kernel_compat::run_traced(|| apprun::run_as_apprun(&sharun_dir, bin_dir, &exec_args));
		}
		apprun::run_as_apprun(&sharun_dir, bin_dir, &exec_args);
	} else if bin_name == "gio-launch-desktop" {
		gio_launch_desktop::run(&exec_args);
	}
	let mut recovered = false;
	let mut bin = if Path::new(&bin_name).is_absolute() {
		bin_name.clone()
	} else {
		find_payload(&sharun_dir, &bin_name).unwrap_or_else(|| format!("{shared_bin}/{bin_name}"))
	};

	if !Path::new(&bin).exists() && !Path::new(&bin_name).is_absolute() {
		if let Ok(true) = is_script(&PathBuf::from(&bin_name)) {
			let err = Command::new(&bin_name).args(exec_args).exec();
			eprintln!("Failed to exec script {bin_name}: {err}");
			exit(1)
		}
		if let Some(path) = which(&bin_name) {
			bin = path.to_string_lossy().to_string()
		} else if let Some(payload) = find_payload(&sharun_dir, arg0_name) {
			// a program that re-execs /proc/self/exe (runc and crun do it through
			// a sealed memfd) comes back named after that memfd instead of after
			// itself, so the name the caller used is the only one left
			bin_name = arg0_name.to_string();
			bin = payload
		} else if let Some((name, path)) = reexec_payload(&sharun_dir) {
			// the caller's argv[0] named nothing either: the program cloned
			// itself into a memfd and exec'd that, so the only record of what it
			// was is the one we left in the environment before starting it
			bin_name = name;
			bin = path;
			recovered = true
		} else {
			eprintln!("Failed to find '{bin_name}' in PATH, '{dot_bin}' or '{shared_bin}'");
			exit(1)
		}
	}

	// a program that clones /proc/self/exe into a memfd and execs it gets sharun
	// back with no executable path left to derive a payload from, so record what
	// we are about to run. Only a hop that had to use that record is counted:
	// an ordinary launch through bin/<name> knows its payload and starts the
	// count over, so a deep process tree cannot trip the limit. crun stops on
	// its own anyway, by seeing the seal bits of the memfd (is_self_cloned)
	env::set_var("SHARUN_BIN_NAME", &bin_name);
	if recovered {
		let depth: u32 = get_env_var("SHARUN_REEXEC_DEPTH").parse().unwrap_or(0);
		if depth >= 8 {
			eprintln!("Gave up re-executing '{bin_name}' after {depth} hops");
			exit(1)
		}
		env::set_var("SHARUN_REEXEC_DEPTH", (depth + 1).to_string());
	} else {
		env::remove_var("SHARUN_REEXEC_DEPTH")
	}

	let is_elf32_bin = is_elf32(&bin).unwrap_or_else(|err|{
		eprintln!("Failed to check ELF class: {bin}: {err}");
		exit(1)
	});

	let elf_bytes = get_elf(&bin, is_elf32_bin).unwrap_or_else(|err|{
		eprintln!("Failed to read ELF: {}: {err}", &bin);
		exit(1)
	});

	let is_static_bin = is_static_elf(&elf_bytes).unwrap_or(false);

	let mut library_path = if is_elf32_bin {
		lib32
	} else {
		lib
	};

	let unset_envs = read_dotenv(&sharun_dir);

	if get_env_var("SHARUN_ALLOW_LD_PRELOAD") != "1" {
		env::remove_var("LD_PRELOAD")
	}
	env::remove_var("SHARUN_ALLOW_LD_PRELOAD");

	if get_env_var("SHARUN_ALLOW_QT_PLUGIN_PATH") != "1" {
		env::remove_var("QT_PLUGIN_PATH")
	}
	env::remove_var("SHARUN_ALLOW_QT_PLUGIN_PATH");

	let interpreter = if is_static_bin {
		PathBuf::new()
	} else {
		get_interpreter(&library_path).unwrap_or_else(|_|{
			eprintln!("Interpreter not found!");
			exit(1)
		})
	};

	let working_dir = &get_env_var("SHARUN_WORKING_DIR");
	if !working_dir.is_empty() {
		env::set_current_dir(working_dir).unwrap_or_else(|err|{
			eprintln!("Failed to change working directory: {working_dir}: {err}");
			exit(1)
		});
		env::remove_var("SHARUN_WORKING_DIR")
	}

	let mesa_path = get_env_var("SHARUN_MESA_PATH");
	let (mesa_share, mesa_lib): (Option<String>, Option<String>) = if !mesa_path.is_empty() {
		if Path::new(&mesa_path).is_dir() {
			let share = format!("{mesa_path}/share");
			let lib = format!("{mesa_path}/lib");
			env::remove_var("SHARUN_MESA_PATH");
			(Some(share), Some(lib))
		} else {
			eprintln!("WARNING: SHARUN_MESA_PATH points to an invalid location: '{mesa_path}'");
			(None, None)
		}
	} else {
		(None, None)
	};

	let mut lib_path_data = set_appdir_env::setup(bin_dir, &library_path, &sharun_dir, mesa_share.as_deref(), mesa_lib.as_deref());

	if !lib_path_data.is_empty() {
		lib_path_data = lib_path_data.trim().into();
		library_path = lib_path_data
			.replace("\n", ":")
			.replace("+", &library_path)
	}

	drop(lib_path_data);

	// the sharun-preload dir is part of the search path so the --preload
	// flag and the .preload file can use bare names instead of full paths
	let lib_dir = if is_elf32_bin { "lib32" } else { "lib" };
	let preload_dir = &format!("{sharun_dir}/{lib_dir}/sharun-preload");
	if Path::new(preload_dir).is_dir() {
		library_path += &format!(":{preload_dir}");
	}

	let ld_library_path_env = &get_env_var("LD_LIBRARY_PATH");
	if !ld_library_path_env.is_empty() {
		library_path += &format!(":{ld_library_path_env}")
	}

	if let Some(ml) = &mesa_lib {
		if Path::new(ml).is_dir() {
			library_path = format!("{}:{}", ml, library_path);
		}
	}

	let extra_library_path = get_env_var("SHARUN_EXTRA_LIBRARY_PATH");
	if !extra_library_path.is_empty() {
		library_path = format!("{}:{}", extra_library_path, library_path);
		env::remove_var("SHARUN_EXTRA_LIBRARY_PATH");
	}

	if Path::new("/etc/libnvidiacurrent").is_dir() {
		library_path += ":/etc/libnvidiacurrent";
	}

	library_path += ":/usr/local/lib:/usr/lib:/lib";
	if is_elf32_bin {
		library_path += ":/usr/local/lib32:/usr/lib32:/lib32";
		if let Some(triplet) = multiarch_triplet_32() {
			library_path += &format!(":/usr/lib/{triplet}")
		}
	} else {
		library_path += ":/usr/local/lib64:/usr/lib64:/lib64";
		if let Some(triplet) = multiarch_triplet() {
			library_path += &format!(":/usr/lib/{triplet}")
		}
	}

	let cache_library_path = get_ld_cache_dirs("/etc/ld.so.cache");
	if !cache_library_path.is_empty() {
		library_path += &format!(":{cache_library_path}");
	}

	library_path += ":/run/opengl-driver/lib:/run/current-system/sw/lib";

	let fallback_library_path = get_env_var("SHARUN_FALLBACK_LIBRARY_PATH");
	if !fallback_library_path.is_empty() {
		library_path = format!("{}:{}", library_path, fallback_library_path);
		env::remove_var("SHARUN_FALLBACK_LIBRARY_PATH");
	}

	for var_name in unset_envs {
		env::remove_var(var_name)
	}

	if get_env_var("SHARUN_PRINTENV") == "1" {
		env::remove_var("SHARUN_PRINTENV");
		for (key, value) in env::vars_os() {
			eprintln!("{}={}", key.to_string_lossy(), value.to_string_lossy())
		}
	}

	let _bwrap_keep_fd: Option<std::ffi::c_int> = if bin_name == "bwrap" {
		let path_val = get_env_var("PATH");
		let (new_args, keep_fd) = bwrap_wrapper::process_bwrap_args(
			exec_args, &sharun_dir, &sharun_dir, &path_val
		);
		exec_args = new_args;
		keep_fd
	} else {
		None
	};

	if bin_name == "bwrap" && find_payload(&sharun_dir, "bwrap").is_none() {
		let hostpath = get_env_var("HOSTPATH");
		let search_path = if !hostpath.is_empty() { hostpath } else { get_env_var("PATH") };
		match bwrap_wrapper::find_system_bwrap(&search_path, &sharun) {
			Some(bwrap_path) => {
				eprintln!("bwrap-wrapper: shared/bin/bwrap not found, using system bwrap: {bwrap_path}");
				let err = Command::new(&bwrap_path).args(&exec_args).exec();
				eprintln!("bwrap-wrapper: failed to exec system bwrap '{bwrap_path}': {err}");
				exit(1);
			}
			None => {
				eprintln!("bwrap-wrapper: bwrap not found in shared/bin or system PATH");
				exit(1);
			}
		}
	}

	let is_patched_bin = is_patched_elf(&bin, &elf_bytes);

	let mut interpreter_args: Vec<CString> = Vec::new();
	if !is_static_bin && !is_patched_bin {
		interpreter_args.append(&mut vec![
			CString::from_str(&interpreter.to_string_lossy()).unwrap_or_default(),
			CString::new("--library-path").unwrap_or_default(),
			CString::new(&*library_path).unwrap_or_default(),
			CString::new("--argv0").unwrap_or_default()
		]);

		let argv0 = if let Some(argv0) = target_argv0.as_deref() {
			argv0.to_string()
		} else if is_elf32_bin {
			bin.clone()
		} else if is_reexec() {
			// Re-execs through /proc/self/exe (podman/containers-storage,
			// runc/crun) set argv[0] to a helper name and expect it back
			// verbatim; containers/storage compares it exactly. Keep the
			// canonical path for every normal launch.
			arg0.to_string_lossy().to_string()
		} else {
			arg0_path.to_string_lossy().to_string()
		};
		interpreter_args.push(CString::new(argv0).unwrap_or_default());

		let preload = read_preload(&sharun_dir, is_elf32_bin);
		if !preload.is_empty() {
			interpreter_args.append(&mut vec![
				CString::new("--preload").unwrap_or_default(),
				CString::new(preload.join(" ")).unwrap_or_default()
			])
		}

		interpreter_args.push(CString::new(&*bin).unwrap_or_default());
		for arg in &exec_args {
			interpreter_args.push(CString::from_str(arg).unwrap_or_default())
		}
	}

	if let Some(target_exe) = &target_exe {
		// AnyLinux in the target consumes this marker at load time.
		env::set_var(TARGET_EXE_ENV, target_exe);
	}

	if is_static_bin {
		drop(elf_bytes);
		let mut cmd = Command::new(&bin);
		cmd.args(exec_args);
		if let Some(argv0) = &target_argv0 {
			cmd.arg0(argv0);
		}
		let err = cmd.exec();
		eprint!("Failed to exec: {bin}: {err}");
		exit(1)
	} else if is_patched_bin || is_elf32_bin {
		let err = if is_patched_bin {
			drop(elf_bytes);
			let temp_ld = "/tmp/.ld-sharun.so.67";
			let tmp_ld = format!("{temp_ld}.{}", std::process::id());
			std::fs::copy(&interpreter, &tmp_ld).unwrap_or_else(|err|{
				eprintln!("Failed to copy interpreter to {tmp_ld}: {err}");
				exit(1)
			});
			let _ = std::fs::set_permissions(&tmp_ld, std::fs::Permissions::from_mode(0o777));
			std::fs::rename(&tmp_ld, &temp_ld).unwrap_or_else(|err|{
				eprintln!("Failed to install interpreter to {temp_ld}: {err}");
				exit(1)
			});
			env::set_var("LD_LIBRARY_PATH", &library_path);
			let preload = read_preload(&sharun_dir, is_elf32_bin);
			if !preload.is_empty() {
				env::set_var("LD_PRELOAD", preload.join(" "));
			}
			let mut cmd = Command::new(&bin);
			cmd.args(exec_args);
			if let Some(argv0) = &target_argv0 {
				cmd.arg0(argv0);
			}
			cmd.exec()
		} else {
			drop(elf_bytes);
			let interpreter_args: Vec<String> = interpreter_args.iter()
				.map(|s| s.clone().into_string().unwrap_or_default()).skip(1).collect();
			Command::new(interpreter)
				.args(interpreter_args)
				.exec()
		};
		eprint!("Failed to exec: {bin}: {err}");
		exit(1)
	} else {
		drop(elf_bytes);
		let envs: Vec<CString> = env::vars_os()
			.map(|(key, value)| CString::new(
				format!("{}={}", key.to_string_lossy(), value.to_string_lossy())
		).unwrap_or_default()).collect();

		userland_execve::exec(
			interpreter.as_path(),
			&interpreter_args,
			&envs,
		)
	}
}

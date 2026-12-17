// bwrap-wrapper — intercepts bubblewrap to inject essential bind mounts
// and remap hardcoded paths inside the sandbox.
//
// Many applications sandbox themselves via bwrap (e.g. WebKitGTK) but don't
// account for AppImage paths. Symlinks created by sharun in /tmp become
// unresolvable inside the sandbox. This wrapper injects:
//   --bind $APPDIR $APPDIR   so the AppImage mount is visible inside
//   --bind /tmp /tmp         so sharun's /tmp symlinks stay valid
//   --setenv SHARUN_DIR ...  so child processes know the symlink prefix
//   --setenv APPDIR ...      so the AppDir path survives into the sandbox
//   --setenv PATH ...        so binaries in $APPDIR/bin get executed always
//   --proc /proc             so that sharun can read /proc/self/exe and work
//
// With the host's NVIDIA driver loaded it also binds the host library
// directories (/usr/lib, /usr/lib64, /run/opengl-driver) read-only. quick-sharun
// rewrites the /usr/lib strings of applications like WebKitGTK to point inside
// the AppDir, which turns their own `--ro-bind-try /usr/lib /usr/lib` into a
// bind of the AppDir, and the driver's userspace (GBM backends, EGL libraries)
// would not exist in the sandbox.
//
// It also rewrites hardcoded command paths (e.g. /usr/bin/xdg-dbus-proxy) to
// their AppDir equivalents when found, so the AppImage's bundled binaries are
// used instead of the host.
//
// --seccomp is stripped because it blocks lstat, which sharun needs to resolve
// /proc/self/exe for binaries running inside the sandbox.
//
// Two codepaths: "--args N" (options passed through a pipe, used by WebKitGTK)
// and plain argv.

use std::os::unix::io::{FromRawFd, IntoRawFd, RawFd};
use std::path::Path;

use crate::utils::get_env_var;

use nix::unistd::{access, pipe, AccessFlags};

fn opt_arg_count(arg: &str) -> usize {
	match arg {
		"--overlay" => 3,
		"--bind" | "--ro-bind" | "--bind-try" | "--ro-bind-try" |
		"--dev-bind" | "--dev-bind-try" | "--bind-data" | "--ro-bind-data" |
		"--file" | "--ro-file" | "--dev-mknod" | "--symlink" |
		"--chmod" | "--bind-fd" | "--ro-bind-fd" | "--setenv" => 2,
		"--tmpfs" | "--proc" | "--dev" | "--devpts" | "--mqueue" |
		"--hostname" | "--seccomp" | "--block-fd" | "--userns" |
		"--uid" | "--gid" | "--chdir" | "--unsetenv" | "--lock-file" |
		"--sync-fd" | "--info-fd" | "--json-status-fd" | "--add-seccomp-fd" |
		"--add-feature" | "--args" | "--dir" | "--remount-ro" |
		"--perms" | "--size" | "--argv0" | "--overlay-src" |
		"--tmp-overlay" | "--ro-overlay" | "--exec-label" | "--file-label" |
		"--userns-block-fd" | "--pidns" => 1,
		_ => 0,
	}
}

fn find_cmd_idx(args: &[String]) -> usize {
	let mut i = 0;
	while i < args.len() {
		if args[i] == "--" {
			return i;
		}
		if args[i].starts_with('-') {
			i += 1 + opt_arg_count(&args[i]);
			continue;
		}
		return i;
	}
	args.len()
}

/// Host directories that hold the GPU driver userspace, the ones an
/// application that is not patched by quick-sharun binds itself.
const HOST_DRIVER_DIRS: [&str; 3] = ["/run/opengl-driver", "/usr/lib", "/usr/lib64"];

fn nvidia_driver_loaded_at(version_path: &Path, prime_opt_out: &str) -> bool {
	prime_opt_out != "1" && version_path.exists()
}

fn nvidia_driver_loaded() -> bool {
	nvidia_driver_loaded_at(
		Path::new("/sys/module/nvidia/version"),
		&get_env_var("SHARUN_NO_NVIDIA_EGL_PRIME"),
	)
}

fn host_driver_binds(nvidia_loaded: bool) -> Vec<String> {
	let mut inj = Vec::new();
	if !nvidia_loaded {
		return inj;
	}
	for dir in HOST_DRIVER_DIRS {
		inj.push("--ro-bind-try".into());
		inj.push(dir.into());
		inj.push(dir.into());
	}
	inj
}

fn build_injections(appdir: &str, sharun_dir: &str, path: &str) -> Vec<String> {
	let mut inj = Vec::new();

	inj.push("--proc".into());
	inj.push("/proc".into());

	if !appdir.is_empty() {
		inj.push("--bind".into());
		inj.push(appdir.into());
		inj.push(appdir.into());
	}

	inj.push("--bind".into());
	inj.push("/tmp".into());
	inj.push("/tmp".into());

	if !sharun_dir.is_empty() {
		inj.push("--setenv".into());
		inj.push("SHARUN_DIR".into());
		inj.push(sharun_dir.into());
	}

	if !appdir.is_empty() {
		inj.push("--setenv".into());
		inj.push("APPDIR".into());
		inj.push(appdir.into());
	}

	if !path.is_empty() {
		inj.push("--setenv".into());
		inj.push("PATH".into());
		inj.push(path.into());
	}

	inj
}

fn try_remap_path(path: &str, appdir: &str) -> Option<String> {
	if !path.starts_with('/') || appdir.is_empty() {
		return None;
	}
	let base = path.rsplit('/').next()?;
	if base.is_empty() {
		return None;
	}
	for dir in &["bin", "lib", "libexec"] {
		let candidate = format!("{appdir}/{dir}/{base}");
		if access(candidate.as_str(), AccessFlags::X_OK).is_ok() {
			return Some(candidate);
		}
	}
	None
}

fn remap_command(args: &mut Vec<String>, appdir: &str) {
	if appdir.is_empty() {
		return;
	}
	let mut i = 0;
	while i < args.len() {
		if args[i] == "--" {
			if i + 1 < args.len() {
				if let Some(r) = try_remap_path(&args[i + 1], appdir) {
					args[i + 1] = r;
				}
			}
			return;
		}
		if args[i].starts_with('-') {
			i += 1 + opt_arg_count(&args[i]);
			continue;
		}
		if let Some(r) = try_remap_path(&args[i], appdir) {
			args[i] = r;
		}
		return;
	}
}

fn read_fd_all(fd: RawFd) -> Vec<u8> {
	use std::io::Read;
	let mut file = unsafe { std::fs::File::from_raw_fd(fd) };
	let mut buf = Vec::new();
	let _ = file.read_to_end(&mut buf);
	buf
}

fn serialize_to_pipe(args: &[String]) -> Option<RawFd> {
	use std::io::Write;

	let mut buf = Vec::new();
	for arg in args {
		buf.extend_from_slice(arg.as_bytes());
		buf.push(0);
	}

	let (read_fd, write_fd) = pipe().ok()?;

	let read_raw = read_fd.into_raw_fd();
	let write_raw = write_fd.into_raw_fd();

	let mut writer = unsafe { std::fs::File::from_raw_fd(write_raw) };
	if writer.write_all(&buf).is_err() {
		eprintln!("bwrap-wrapper: failed to write to pipe");
		std::process::exit(1);
	}
	drop(writer);

	Some(read_raw)
}

fn process_args_pipe(
	exec_args: &[String],
	args_idx: usize,
	args_fd: RawFd,
	injections: &[String],
	driver_binds: &[String],
	appdir: &str,
) -> (Vec<String>, Option<RawFd>) {
	let content = read_fd_all(args_fd);

	let fd_args: Vec<String> = content
		.split(|&b| b == 0)
		.filter(|s| !s.is_empty())
		.map(|s| String::from_utf8_lossy(s).into_owned())
		.collect();

	let cmd_idx = find_cmd_idx(&fd_args);

	let mut pipe_opts: Vec<String> = driver_binds.to_vec();
	{
		let mut i = 0;
		while i < cmd_idx {
			if fd_args[i] == "--seccomp" {
				i += 2;
				continue;
			}
			pipe_opts.push(fd_args[i].clone());
			i += 1;
		}
	}
	pipe_opts.extend_from_slice(injections);

	let new_fd = serialize_to_pipe(&pipe_opts).unwrap_or_else(|| {
		eprintln!("bwrap-wrapper: failed to create pipe");
		std::process::exit(1);
	});

	let fd_str = new_fd.to_string();
	let mut new_args: Vec<String> = Vec::new();

	for (i, arg) in exec_args.iter().enumerate() {
		if i == args_idx {
			new_args.push("--args".into());
			new_args.push(fd_str.clone());
		} else if i == args_idx + 1 {
			continue;
		} else {
			new_args.push(arg.clone());
		}
	}

	new_args.extend(fd_args[cmd_idx..].iter().cloned());

	remap_command(&mut new_args, appdir);

	(new_args, Some(new_fd))
}

fn process_args_direct(
	exec_args: &[String],
	injections: &[String],
	driver_binds: &[String],
	appdir: &str,
) -> Vec<String> {
	let mut stripped: Vec<String> = Vec::with_capacity(exec_args.len());
	{
		let mut i = 0;
		while i < exec_args.len() {
			if exec_args[i] == "--seccomp" {
				i += 2;
				continue;
			}
			stripped.push(exec_args[i].clone());
			i += 1;
		}
	}

	let insert_at = find_cmd_idx(&stripped);

	let mut new_args: Vec<String> = Vec::with_capacity(driver_binds.len() + stripped.len() + injections.len());
	new_args.extend_from_slice(driver_binds);
	for (i, arg) in stripped.iter().enumerate() {
		if i == insert_at {
			for inj in injections {
				new_args.push(inj.clone());
			}
		}
		new_args.push(arg.clone());
	}
	if insert_at >= stripped.len() {
		for inj in injections {
			new_args.push(inj.clone());
		}
	}

	remap_command(&mut new_args, appdir);

	new_args
}

fn process_bwrap_args_with(
	exec_args: Vec<String>,
	appdir: &str,
	sharun_dir: &str,
	path: &str,
	nvidia_loaded: impl FnOnce() -> bool,
) -> (Vec<String>, Option<RawFd>) {
	let injections = build_injections(appdir, sharun_dir, path);
	let driver_binds = host_driver_binds(nvidia_loaded());

	for (i, arg) in exec_args.iter().enumerate() {
		if arg == "--args" && i + 1 < exec_args.len() {
			if let Ok(fd) = exec_args[i + 1].parse::<RawFd>() {
				return process_args_pipe(&exec_args, i, fd, &injections, &driver_binds, appdir);
			}
		}
	}

	(process_args_direct(&exec_args, &injections, &driver_binds, appdir), None)
}

pub fn process_bwrap_args(
	exec_args: Vec<String>,
	appdir: &str,
	sharun_dir: &str,
	path: &str,
) -> (Vec<String>, Option<RawFd>) {
	process_bwrap_args_with(exec_args, appdir, sharun_dir, path, nvidia_driver_loaded)
}

pub fn find_system_bwrap(search_path: &str, sharun: &Path) -> Option<String> {
	for dir in search_path.split(':') {
		if dir.is_empty() {
			continue;
		}
		let candidate = format!("{dir}/bwrap");
		let candidate_path = Path::new(&candidate);
		if crate::utils::is_exe(candidate_path) &&
			!crate::utils::is_hardlink(sharun, candidate_path) {
			return Some(candidate);
		}
	}
	None
}

#[cfg(test)]
mod tests {
	use super::*;

	fn strs(v: &[&str]) -> Vec<String> {
		v.iter().map(|s| s.to_string()).collect()
	}

	#[test]
	fn no_host_driver_binds_without_nvidia() {
		assert!(host_driver_binds(false).is_empty());
	}

	#[test]
	fn host_driver_binds_are_read_only_identity_binds() {
		let inj = host_driver_binds(true);
		assert_eq!(inj.len(), HOST_DRIVER_DIRS.len() * 3);
		for (chunk, dir) in inj.chunks(3).zip(HOST_DRIVER_DIRS) {
			assert_eq!(chunk, strs(&["--ro-bind-try", dir, dir]));
		}
	}

	#[test]
	fn nvidia_gate_checks_module_file_and_opt_out() {
		let dir = std::env::temp_dir().join(format!("sharun-test-nvidia-{}", std::process::id()));
		std::fs::create_dir_all(&dir).unwrap();
		let module = dir.join("version");
		assert!(!nvidia_driver_loaded_at(&module, ""));
		std::fs::write(&module, "550.0\n").unwrap();
		assert!(nvidia_driver_loaded_at(&module, ""));
		assert!(!nvidia_driver_loaded_at(&module, "1"));
		std::fs::remove_dir_all(&dir).unwrap();
	}

	#[test]
	fn host_driver_binds_go_before_app_args() {
		let driver = host_driver_binds(true);
		let app_args = strs(&["--tmpfs", "/tmp", "--ro-bind", "/somewhere", "/usr/lib", "--", "WPEWebProcess"]);
		let injections = strs(&["--proc", "/proc", "--bind", "/tmp", "/tmp"]);
		let out = process_args_direct(&app_args, &injections, &driver, "");
		assert_eq!(&out[..driver.len()], &driver[..]);
		let tmpfs = out.iter().position(|a| a == "--tmpfs").unwrap();
		assert_eq!(tmpfs, driver.len());
		let app_bind = out
			.windows(3)
			.position(|w| w[0] == "--ro-bind" && w[1] == "/somewhere" && w[2] == "/usr/lib")
			.unwrap();
		assert!(driver.len() < app_bind);
		let bind_tmp = out
			.windows(3)
			.position(|w| w[0] == "--bind" && w[1] == "/tmp" && w[2] == "/tmp")
			.unwrap();
		assert!(tmpfs < bind_tmp, "the /tmp bind must stay after the app's --tmpfs /tmp");
		assert_eq!(out.last().unwrap(), "WPEWebProcess");
	}

	#[test]
	fn host_driver_binds_go_before_app_args_in_pipe() {
		use std::fs::File;
		use std::io::{Read, Write};
		use std::os::unix::io::FromRawFd;

		let (read_fd, write_fd) = pipe().unwrap();
		let read_raw = read_fd.into_raw_fd();
		let write_raw = write_fd.into_raw_fd();
		let fd_args = ["--tmpfs", "/tmp", "--ro-bind", "/somewhere", "/usr/lib", "--", "WPEWebProcess"];
		let mut data = Vec::new();
		for arg in fd_args {
			data.extend_from_slice(arg.as_bytes());
			data.push(0);
		}
		let mut writer = unsafe { File::from_raw_fd(write_raw) };
		writer.write_all(&data).unwrap();
		drop(writer);

		let driver = host_driver_binds(true);
		let injections = strs(&["--proc", "/proc", "--bind", "/tmp", "/tmp"]);
		// A sentinel old fd string so the assertion below can tell the new pipe fd apart.
		let exec_args = strs(&["--args", "99999"]);
		let (new_args, keep_fd) = process_args_pipe(&exec_args, 0, read_raw, &injections, &driver, "");
		let keep_fd = keep_fd.unwrap();
		assert_eq!(new_args[0], "--args");
		assert_eq!(new_args[1], keep_fd.to_string());
		assert_ne!(new_args[1], "99999");
		assert_eq!(new_args.last().unwrap(), "WPEWebProcess");

		let mut f = unsafe { File::from_raw_fd(keep_fd) };
		let mut out = String::new();
		f.read_to_string(&mut out).unwrap();
		let out: Vec<String> = out.split('\0').filter(|s| !s.is_empty()).map(String::from).collect();
		assert_eq!(&out[..driver.len()], &driver[..]);
		let tmpfs = out.iter().position(|a| a == "--tmpfs").unwrap();
		assert_eq!(tmpfs, driver.len());
		let app_bind = out
			.windows(3)
			.position(|w| w[0] == "--ro-bind" && w[1] == "/somewhere" && w[2] == "/usr/lib")
			.unwrap();
		assert!(driver.len() < app_bind);
		let bind_tmp = out
			.windows(3)
			.position(|w| w[0] == "--bind" && w[1] == "/tmp" && w[2] == "/tmp")
			.unwrap();
		assert!(tmpfs < bind_tmp, "the /tmp bind must stay after the app's --tmpfs /tmp");
	}

	#[test]
	fn gate_controls_driver_binds() {
		let exec_args = strs(&["--tmpfs", "/tmp", "--", "WPEWebProcess"]);
		let (with, _) = process_bwrap_args_with(
			exec_args.clone(), "/app", "/sharun", "/bin", || true,
		);
		assert_eq!(&with[..host_driver_binds(true).len()], &host_driver_binds(true)[..]);
		let (without, _) = process_bwrap_args_with(
			exec_args, "/app", "/sharun", "/bin", || false,
		);
		assert!(without.iter().all(|a| !HOST_DRIVER_DIRS.contains(&a.as_str())));
	}
}

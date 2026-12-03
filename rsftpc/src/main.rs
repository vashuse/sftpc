//! Temporary password-protected SFTP server for unprivileged users; the Rust variant of
//! compat_sftpc.sh. The host's sshd runs in new user, mount and PID namespaces on a tmpfs
//! root. External programs: newuidmap/newgidmap and sshd itself.

use base64::{
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD},
    Engine,
};
use ed25519_dalek::SigningKey;
use sha2::{Digest, Sha256};
use sha_crypt::{PasswordHasher, ShaCrypt};
use std::{
    convert::Infallible,
    env,
    ffi::{CStr, CString, OsStr, OsString},
    fs::{self, OpenOptions},
    io::{self, Write},
    mem,
    os::unix::{
        ffi::{OsStrExt, OsStringExt},
        fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
        process::CommandExt,
    },
    path::{Path, PathBuf},
    process::{self, Command},
    ptr,
};

const SSHD: &str = "/usr/sbin/sshd";
/// sshd keeps KILL (children), SETGID and SETUID (drop to users) and SYS_CHROOT (jail).
const SSHD_CAPS: [u32; 4] = [5, 6, 7, 18];
const PASSWD: &str = "root:x:0:0:root:/root:/bin/false\n\
                      sshuser:x:1000:1000:SFTP:/data:/bin/false\n\
                      sshd:x:65534:65534:Privilege separation:/var/empty:/bin/false\n";

/// Everything the namespace processes need, prepared before forking.
struct Server {
    root: PathBuf,
    src: PathBuf,
    config: String,
    key: Vec<u8>,
    hash: String,
    banner: String,
    diag: bool,
}

/// The temporary directory, removed when the supervisor is done.
struct Temp(PathBuf);
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[repr(C)]
struct CapHeader {
    version: u32,
    pid: i32,
}
#[repr(C)]
#[derive(Default)]
struct CapData {
    effective: u32,
    permitted: u32,
    inheritable: u32,
}

fn fail<T>(s: impl Into<String>) -> Result<T, String> {
    Err(s.into())
}
fn last(what: &str) -> String {
    format!("{what}: {}", io::Error::last_os_error())
}
/// Checks a libc return value; -1 means failure.
fn sys(rc: impl Into<i64>, what: &str) -> Result<(), String> {
    if rc.into() == -1 {
        Err(last(what))
    } else {
        Ok(())
    }
}
fn c(s: impl AsRef<OsStr>) -> Result<CString, String> {
    CString::new(s.as_ref().as_bytes()).map_err(|_| "NUL byte in path".into())
}
/// prctl(2), passing unsigned longs as the kernel reads them.
fn prctl(option: libc::c_int, arg2: libc::c_ulong, arg3: libc::c_ulong) -> libc::c_int {
    unsafe { libc::prctl(option, arg2, arg3, 0 as libc::c_ulong, 0 as libc::c_ulong) }
}
fn mount(
    src: impl AsRef<OsStr>,
    target: impl AsRef<OsStr>,
    fstype: &str,
    flags: libc::c_ulong,
    data: &str,
) -> Result<(), String> {
    let target = target.as_ref();
    let (s, t, f, d) = (c(src)?, c(target)?, c(fstype)?, c(data)?);
    sys(
        unsafe { libc::mount(s.as_ptr(), t.as_ptr(), f.as_ptr(), flags, d.as_ptr().cast()) },
        &format!("mount {}", Path::new(target).display()),
    )
}
/// Bind mount, then apply `flags` with a remount (a new bind ignores them).
fn bind(src: impl AsRef<OsStr>, target: &str, flags: libc::c_ulong) -> Result<(), String> {
    mount(src, target, "", libc::MS_BIND, "")?;
    mount("", target, "", libc::MS_BIND | libc::MS_REMOUNT | flags, "")
}
fn mkdir(path: &str) -> Result<(), String> {
    fs::create_dir_all(path).map_err(|e| format!("mkdir {path}: {e}"))
}
fn write_file(path: &str, data: &[u8], mode: u32) -> Result<(), String> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(path)
        .and_then(|mut f| f.write_all(data))
        .map_err(|e| format!("write {path}: {e}"))
}
fn chown_root(path: &str) -> Result<(), String> {
    let p = c(path)?;
    sys(unsafe { libc::chown(p.as_ptr(), 0, 0) }, &format!("chown {path}"))
}

fn random(b: &mut [u8]) -> Result<(), String> {
    let mut n = 0;
    while n < b.len() {
        let r = unsafe { libc::getrandom(b[n..].as_mut_ptr().cast(), b.len() - n, 0) };
        if r < 0 {
            if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(last("getrandom"));
        }
        n += r as usize;
    }
    Ok(())
}
/// 12 random bytes as six groups of four hex digits.
fn password() -> Result<String, String> {
    let mut b = [0u8; 12];
    random(&mut b)?;
    Ok(b.chunks(2)
        .map(|p| format!("{:02x}{:02x}", p[0], p[1]))
        .collect::<Vec<_>>()
        .join("-"))
}
fn sshstr(v: &mut Vec<u8>, b: &[u8]) {
    v.extend_from_slice(&(b.len() as u32).to_be_bytes());
    v.extend_from_slice(b);
}
/// Splits a length-prefixed SSH string off the front of `b`.
fn take_sshstr<'a>(b: &mut &'a [u8]) -> Option<&'a [u8]> {
    let (len, rest) = b.split_at_checked(4)?;
    let (s, rest) = rest.split_at_checked(u32::from_be_bytes(len.try_into().ok()?) as usize)?;
    *b = rest;
    Some(s)
}
/// An unencrypted Ed25519 key in OpenSSH's format.
fn hostkey() -> Result<Vec<u8>, String> {
    let mut seed = [0u8; 32];
    let mut check = [0u8; 4];
    random(&mut seed)?;
    random(&mut check)?;
    let pk = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
    let mut public = Vec::new();
    sshstr(&mut public, b"ssh-ed25519");
    sshstr(&mut public, &pk);
    let mut secret = [0u8; 64];
    secret[..32].copy_from_slice(&seed);
    secret[32..].copy_from_slice(&pk);
    let mut private = [check, check].concat();
    sshstr(&mut private, b"ssh-ed25519");
    sshstr(&mut private, &pk);
    sshstr(&mut private, &secret);
    sshstr(&mut private, b"rsftpc host key");
    for x in 1..=8 - private.len() % 8 {
        private.push(x as u8);
    }
    let mut blob = b"openssh-key-v1\0".to_vec();
    sshstr(&mut blob, b"none"); // cipher
    sshstr(&mut blob, b"none"); // KDF
    sshstr(&mut blob, b""); // KDF options
    blob.extend_from_slice(&1u32.to_be_bytes());
    sshstr(&mut blob, &public);
    sshstr(&mut blob, &private);
    let mut out = b"-----BEGIN OPENSSH PRIVATE KEY-----\n".to_vec();
    for line in STANDARD.encode(blob).as_bytes().chunks(70) {
        out.extend_from_slice(line);
        out.push(b'\n');
    }
    out.extend_from_slice(b"-----END OPENSSH PRIVATE KEY-----\n");
    seed.fill(0);
    secret.fill(0);
    private.fill(0);
    Ok(out)
}
/// Creates the persistent host key unless it exists.
fn ensure_key(path: &Path) -> Result<(), String> {
    if path.exists() {
        return Ok(());
    }
    let bytes = hostkey()?;
    match OpenOptions::new().write(true).create_new(true).mode(0o600).open(path) {
        Ok(mut f) => f.write_all(&bytes).map_err(|e| format!("write {}: {e}", path.display())),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(()),
        Err(e) => Err(format!("create {}: {e}", path.display())),
    }
}
/// SHA256 fingerprint of an OpenSSH private key's public half.
fn fingerprint(key: &[u8]) -> Option<String> {
    let body: Vec<u8> = key
        .split(|&b| b == b'\n')
        .filter(|line| !line.starts_with(b"-----"))
        .flatten()
        .copied()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    let blob = STANDARD.decode(body).ok()?;
    let mut b = blob.strip_prefix(b"openssh-key-v1\0")?;
    for _ in 0..3 {
        take_sshstr(&mut b)?; // cipher, KDF, KDF options
    }
    b = b.get(4..)?; // number of keys
    let public = take_sshstr(&mut b)?;
    Some(format!("SHA256:{}", STANDARD_NO_PAD.encode(Sha256::digest(public))))
}

/// Start of the first range of at least two subordinate IDs. newuidmap and newgidmap match
/// the first field by login name or UID in both files, never by group.
fn subid(path: &str, owners: &[String; 2]) -> Result<u32, String> {
    let text = fs::read_to_string(path).map_err(|e| format!("read {path}: {e}"))?;
    text.lines()
        .find_map(|line| {
            let [owner, start, count] = line.split(':').collect::<Vec<_>>()[..] else {
                return None;
            };
            let (start, count) = (start.parse::<u32>().ok()?, count.parse::<u32>().ok()?);
            (owners.iter().any(|o| o == owner) && count >= 2 && start.checked_add(1).is_some())
                .then_some(start)
        })
        .ok_or_else(|| format!("{path} needs a range of at least two IDs for {}", owners[0]))
}
fn install_map(helper: &str, pid: libc::pid_t, maps: [(u32, u32); 3]) -> Result<(), String> {
    let mut cmd = Command::new(helper);
    cmd.arg(pid.to_string());
    for (inside, outside) in maps {
        cmd.args([inside.to_string(), outside.to_string(), "1".into()]);
    }
    let out = cmd
        .output()
        .map_err(|e| format!("run {helper}: {e} (install the uidmap package)"))?;
    if out.status.success() {
        Ok(())
    } else {
        fail(format!("{helper}: {}", String::from_utf8_lossy(&out.stderr).trim()))
    }
}

fn send(fd: libc::c_int, b: u8) -> bool {
    unsafe { libc::write(fd, (&b as *const u8).cast(), 1) == 1 }
}
fn recv(fd: libc::c_int) -> Option<u8> {
    let mut b = 0u8;
    (unsafe { libc::read(fd, (&mut b as *mut u8).cast(), 1) } == 1).then_some(b)
}
fn exit_code(status: libc::c_int) -> i32 {
    if libc::WIFEXITED(status) {
        libc::WEXITSTATUS(status)
    } else {
        128 + libc::WTERMSIG(status)
    }
}
fn wait(pid: libc::pid_t) -> i32 {
    let mut status = 0;
    while unsafe { libc::waitpid(pid, &mut status, 0) } != pid {
        if io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
            return 1;
        }
    }
    exit_code(status)
}

/// Blocks the signals supervise() waits for. The namespace processes inherit the mask;
/// exec_sshd() clears it.
fn block_signals() -> Result<libc::sigset_t, String> {
    let mut set: libc::sigset_t = unsafe { mem::zeroed() };
    unsafe { libc::sigemptyset(&mut set) };
    for sig in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP, libc::SIGQUIT, libc::SIGCHLD, libc::SIGALRM] {
        unsafe { libc::sigaddset(&mut set, sig) };
    }
    sys(unsafe { libc::sigprocmask(libc::SIG_BLOCK, &set, ptr::null_mut()) }, "block signals")?;
    Ok(set)
}

/// Starts the namespaces and returns the exit status: sshd's, or 128 + the stop signal.
fn launch(s: &Server, [uid, gid, subuid, subgid]: [u32; 4], set: &libc::sigset_t) -> Result<i32, String> {
    let (mut ready, mut go) = ([0; 2], [0; 2]);
    sys(unsafe { libc::pipe2(ready.as_mut_ptr(), libc::O_CLOEXEC) }, "pipe")?;
    sys(unsafe { libc::pipe2(go.as_mut_ptr(), libc::O_CLOEXEC) }, "pipe")?;
    let supervisor = unsafe { libc::getpid() };
    let pid = unsafe { libc::fork() };
    if pid == 0 {
        unsafe {
            libc::close(ready[0]);
            libc::close(go[1]);
        }
        let code = namespaces(s, supervisor, ready[1], go[0]).unwrap_or_else(|e| {
            eprintln!("rsftpc: {e}");
            1
        });
        unsafe { libc::_exit(code) }
    }
    sys(pid, "fork")?;
    unsafe {
        libc::close(ready[1]);
        libc::close(go[0]);
    }
    // The creator reports once its user namespace exists. IDs 0 (sshd) and 65534 (privilege
    // separation) map to subordinate IDs, 1000 (sshuser) to you.
    if recv(ready[0]) == Some(b'R') {
        match install_map("newuidmap", pid, [(0, subuid), (1000, uid), (65534, subuid + 1)])
            .and_then(|()| install_map("newgidmap", pid, [(0, subgid), (1000, gid), (65534, subgid + 1)]))
        {
            Ok(()) => _ = send(go[1], b'G'),
            Err(e) => eprintln!("rsftpc: {e}"),
        }
    }
    unsafe {
        libc::close(ready[0]);
        libc::close(go[1]);
    }
    Ok(supervise(pid, set))
}

/// Waits for the child process to exit, sending SIGTERM to its process group on the first stop signal (ignoring later ones) and escalating to SIGKILL after 3 seconds.
/// A SIGTERM sent in the milliseconds before sshd setup own signal handlers is dropped, which leaves the stop to SIGKILL.
fn supervise(pid: libc::pid_t, set: &libc::sigset_t) -> i32 {
    let mut stop = 0;
    loop {
        let mut status = 0;
        match unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) } {
            0 => {}
            n if n == pid => return if stop != 0 { 128 + stop } else { exit_code(status) },
            _ => return 1,
        }
        match unsafe { libc::sigwaitinfo(set, ptr::null_mut()) } {
            libc::SIGCHLD | -1 => {}
            libc::SIGALRM => _ = unsafe { libc::kill(-pid, libc::SIGKILL) },
            sig if stop == 0 => unsafe {
                stop = sig;
                libc::kill(-pid, libc::SIGTERM);
                libc::alarm(3);
            },
            _ => {}
        }
    }
}

/// The namespace creator: creates the namespaces, waits for the ID maps, then forks PID 1 of
/// the new PID namespace and waits for it.
fn namespaces(s: &Server, supervisor: libc::pid_t, ready: libc::c_int, go: libc::c_int) -> Result<i32, String> {
    // Own session and process group: terminal signals reach only the supervisor, which stops
    // this group. Die with the supervisor, even if it is SIGKILLed.
    sys(unsafe { libc::setsid() }, "setsid")?;
    sys(prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL as _, 0), "set parent-death signal")?;
    if unsafe { libc::getppid() } != supervisor {
        return Ok(1);
    }
    sys(
        unsafe { libc::unshare(libc::CLONE_NEWUSER | libc::CLONE_NEWNS | libc::CLONE_NEWPID) },
        "create namespaces",
    )?;
    if !send(ready, b'R') || recv(go) != Some(b'G') {
        return Ok(1); // the supervisor reports why
    }
    // Unmapped host groups would otherwise reach sshd as GID 65534.
    sys(unsafe { libc::setgroups(0, ptr::null()) }, "clear supplementary groups")?;
    match unsafe { libc::fork() } {
        -1 => Err(last("fork")),
        0 => {
            eprintln!("rsftpc: {}", server(s).unwrap_err());
            unsafe { libc::_exit(1) }
        }
        pid => Ok(wait(pid)),
    }
}

/// PID 1 of the new PID namespace: builds a root on a tmpfs, pivots into it, becomes sshd.
fn server(s: &Server) -> Result<Infallible, String> {
    unsafe { libc::umask(0o022) };
    // Still your mapped user (namespace UID 1000) here: binding the transfer directory with
    // your credentials keeps it reachable even if it is mode 0700.
    mount("", "/", "", libc::MS_REC | libc::MS_PRIVATE, "")?;
    mount("tmpfs", &s.root, "tmpfs", libc::MS_NOSUID | libc::MS_NODEV, "mode=755")?;
    env::set_current_dir(&s.root).map_err(|e| format!("enter new root: {e}"))?;
    mkdir("jail/data")?;
    bind(&s.src, "jail/data", libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC)?;

    // Become namespace root. The UID change clears the parent-death signal: re-arm it so sshd
    // dies with the namespace creator.
    sys(unsafe { libc::setresgid(0, 0, 0) }, "setresgid")?;
    sys(unsafe { libc::setresuid(0, 0, 0) }, "setresuid")?;
    sys(prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL as _, 0), "set parent-death signal")?;
    // sshd rejects chroot and privilege-separation directories that aren't root-owned.
    chown_root(".")?;
    chown_root("jail")?;
    // The privilege-separation directory is compiled into sshd and differs per distro
    // (run/sshd, var/empty, usr/share/empty.sshd).
    for dir in ["etc", "dev", "proc", "tmp", "run/sshd", "var/empty", "usr", "lib", "lib64"] {
        mkdir(dir)?;
    }
    // Small separate /tmp; SFTP writes go to /jail/data.
    let noexec = libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC;
    mount("tmpfs", "tmp", "tmpfs", noexec, "size=16m,mode=1777")?;
    // The host's sshd runtime, read-only.
    for dir in ["/usr", "/lib", "/lib64"] {
        if Path::new(dir).exists() {
            bind(dir, &dir[1..], libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NODEV)?;
        }
    }
    if Path::new("/usr/share/empty.sshd").is_dir() {
        bind("var/empty", "usr/share/empty.sshd", libc::MS_RDONLY | noexec)?;
    }
    let shadow = format!("root:*:19000:0:99999:7:::\nsshuser:{}:19000:0:99999:7:::\n", s.hash);
    let files: [(&str, &[u8], u32); 7] = [
        ("etc/passwd", PASSWD.as_bytes(), 0o644),
        ("etc/group", b"root:x:0:\nsshuser:x:1000:\nsshd:x:65534:\n", 0o644),
        ("etc/shadow", shadow.as_bytes(), 0o600),
        ("etc/nsswitch.conf", b"passwd: files\ngroup: files\nshadow: files\n", 0o644),
        ("etc/sshd_config", s.config.as_bytes(), 0o644),
        ("etc/ssh_host_ed25519_key", &s.key, 0o600),
        ("dev/null", b"", 0o644),
    ];
    for (path, data, mode) in files {
        write_file(path, data, mode)?;
    }
    if Path::new("/etc/ld.so.cache").exists() {
        fs::copy("/etc/ld.so.cache", "etc/ld.so.cache").map_err(|e| format!("copy ld.so.cache: {e}"))?;
    }
    bind("/dev/null", "dev/null", libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NOEXEC)?;
    mount("proc", "proc", "proc", noexec, "")?;

    // Enter the new root and detach the old one.
    sys(unsafe { libc::syscall(libc::SYS_pivot_root, c".".as_ptr(), c".".as_ptr()) }, "pivot_root")?;
    sys(unsafe { libc::umount2(c".".as_ptr(), libc::MNT_DETACH) }, "detach old root")?;
    env::set_current_dir("/").map_err(|e| format!("chdir /: {e}"))?;
    let check = Command::new(SSHD)
        .args(["-t", "-f", "/etc/sshd_config"])
        .output()
        .map_err(|e| format!("run sshd -t: {e}"))?;
    if !check.status.success() {
        return fail(format!("sshd -t: {}", String::from_utf8_lossy(&check.stderr).trim()));
    }
    exec_sshd(s)
}

/// Reduces capabilities to SSHD_CAPS, sets no_new_privs, prints the banner and execs sshd.
fn exec_sshd(s: &Server) -> Result<Infallible, String> {
    // A UID-0 exec gets the bounding set plus the inheritable set. The loop ends at the first
    // capability the kernel doesn't know.
    for cap in (0..).filter(|cap| !SSHD_CAPS.contains(cap)) {
        if prctl(libc::PR_CAPBSET_DROP, cap.into(), 0) != 0 {
            if io::Error::last_os_error().raw_os_error() == Some(libc::EINVAL) {
                break;
            }
            return Err(last("drop capability"));
        }
    }
    let bits = SSHD_CAPS.iter().fold(0, |bits, cap| bits | 1 << cap);
    let mut header = CapHeader { version: 0x2008_0522, pid: 0 }; // _LINUX_CAPABILITY_VERSION_3
    let data = [CapData { effective: bits, permitted: bits, inheritable: bits }, CapData::default()];
    sys(unsafe { libc::syscall(libc::SYS_capset, &mut header, data.as_ptr()) }, "capset")?;
    // Ambient as well, so the set doesn't depend on root's exec rule (e.g. SECBIT_NOROOT).
    for cap in SSHD_CAPS {
        sys(
            prctl(libc::PR_CAP_AMBIENT, libc::PR_CAP_AMBIENT_RAISE as _, cap.into()),
            "raise ambient capability",
        )?;
    }
    sys(prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0), "set no_new_privs")?;
    let mut out = io::stdout();
    let _ = out.write_all(s.banner.as_bytes());
    if s.diag {
        let _ = out.write_all(report().as_bytes());
    }
    let _ = out.flush();
    // Rust's exec keeps the signal mask; sshd needs SIGTERM and SIGCHLD delivered.
    let mut none: libc::sigset_t = unsafe { mem::zeroed() };
    unsafe { libc::sigemptyset(&mut none) };
    sys(unsafe { libc::sigprocmask(libc::SIG_SETMASK, &none, ptr::null_mut()) }, "unblock signals")?;
    let e = Command::new(SSHD).args(["-D", "-e", "-f", "/etc/sshd_config"]).exec();
    fail(format!("exec {SSHD}: {e}"))
}

/// SFTP_DIAGNOSTICS=1: sshd's credentials and capabilities, ID maps, root tree and mounts.
fn report() -> String {
    let read = |p: &str| fs::read_to_string(p).unwrap_or_else(|e| format!("{e}\n"));
    let mut r = String::from("\n===== SFTP namespace report =====\n\n");
    for ns in ["user", "mnt", "pid"] {
        let link = fs::read_link(format!("/proc/self/ns/{ns}"));
        r += &format!("{ns} namespace: {}\n", link.map_or_else(|e| e.to_string(), |l| l.display().to_string()));
    }
    let keys = ["Uid", "Gid", "Groups", "CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb", "NoNewPrivs", "Seccomp"];
    for line in read("/proc/self/status").lines() {
        if keys.contains(&line.split(':').next().unwrap_or("")) {
            r += &format!("{line}\n");
        }
    }
    for f in ["uid_map", "gid_map", "setgroups"] {
        r += &format!("{f}:\n{}", read(&format!("/proc/self/{f}")));
    }
    r += "\n--- Root tree (namespace IDs; see maps above) ---\n";
    for p in [
        "/", "/etc", "/etc/shadow", "/etc/ssh_host_ed25519_key", "/jail", "/jail/data", "/run/sshd",
        "/var/empty", "/usr/share/empty.sshd", "/tmp", "/dev/null",
    ] {
        if let Ok(m) = fs::metadata(p) {
            r += &format!("{:04o} uid={} gid={} {p}\n", m.mode() & 0o7777, m.uid(), m.gid());
        }
    }
    r + &format!("\n--- Mount table ---\n{}\n===== End namespace report =====\n\n", read("/proc/self/mountinfo"))
}

fn run() -> Result<i32, String> {
    // --- Arguments ---
    let args: Vec<OsString> = env::args_os().collect();
    if !(2..=4).contains(&args.len()) {
        return fail("usage: rsftpc DIRECTORY [PORT [LISTEN_ADDRESS]]   (default: 2222, all interfaces)");
    }
    let src = fs::canonicalize(&args[1]).map_err(|e| format!("{}: {e}", Path::new(&args[1]).display()))?;
    let src_c = c(&src)?;
    if !src.is_dir() || unsafe { libc::access(src_c.as_ptr(), libc::W_OK) } != 0 {
        return fail(format!("directory must exist and be writable: {}", src.display()));
    }
    let port = args
        .get(2)
        .map_or(Some("2222"), |p| p.to_str())
        .and_then(|p| p.parse::<u16>().ok())
        .filter(|&p| p >= 1024)
        .ok_or("port must be 1024-65535")?;
    let listen = match args.get(3).map(|a| a.to_str()) {
        None | Some(Some("")) => None,
        Some(Some(a)) if a.bytes().all(|b| b.is_ascii_alphanumeric() || b"._:%-".contains(&b)) => Some(a),
        Some(_) => return fail("listen address must be an IP address or hostname"),
    };
    let diag = match env::var("SFTP_DIAGNOSTICS").as_deref() {
        Err(_) | Ok("" | "0") => false,
        Ok("1") => true,
        Ok(_) => return fail("SFTP_DIAGNOSTICS must be 0 or 1"),
    };

    // --- Environment checks ---
    let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
    if uid == 0 || unsafe { libc::geteuid() } == 0 {
        return fail("run as an unprivileged user, not root");
    }
    if !Path::new(SSHD).is_file() {
        return fail(format!("{SSHD} is missing"));
    }
    let pw = unsafe { libc::getpwuid(uid) };
    let user = if pw.is_null() {
        uid.to_string()
    } else {
        unsafe { CStr::from_ptr((*pw).pw_name) }.to_string_lossy().into_owned()
    };
    let owners = [user, uid.to_string()];
    let ids = [uid, gid, subid("/etc/subuid", &owners)?, subid("/etc/subgid", &owners)?];

    // --- Host key, password ---
    let state = match env::var_os("XDG_STATE_HOME").filter(|v| !v.is_empty()) {
        Some(dir) => PathBuf::from(dir),
        None => Path::new(&env::var_os("HOME").ok_or("HOME is not set")?).join(".local/state"),
    }
    .join("sftpc");
    fs::create_dir_all(&state).map_err(|e| format!("create {}: {e}", state.display()))?;
    fs::set_permissions(&state, fs::Permissions::from_mode(0o700))
        .map_err(|e| format!("chmod {}: {e}", state.display()))?;
    let key_path = state.join("host_ed25519_key");
    ensure_key(&key_path)?;
    let key = fs::read(&key_path).map_err(|e| format!("read {}: {e}", key_path.display()))?;
    let fp = fingerprint(&key).ok_or_else(|| format!("{} is not an unencrypted OpenSSH key", key_path.display()))?;
    let pass = password()?;
    let mut salt = [0; 12]; // 16 characters once encoded, SHA-crypt's maximum
    random(&mut salt)?;
    let hash = ShaCrypt::SHA512
        .hash_password_with_salt(pass.as_bytes(), &salt)
        .map_err(|e| e.to_string())?
        .to_string();

    // --- sshd configuration and banner ---
    let (listen_config, listen_text) = match listen {
        Some(a) => (format!("ListenAddress {a}"), format!("{a}:{port}")),
        None => (
            "ListenAddress 0.0.0.0\nListenAddress ::".into(),
            format!("all IPv4 and IPv6 interfaces, port {port}"),
        ),
    };
    let config = format!(
        "Port {port}\n{listen_config}\nHostKey /etc/ssh_host_ed25519_key\nPidFile none\nUsePAM no\n\
         PasswordAuthentication yes\nKbdInteractiveAuthentication no\nPubkeyAuthentication no\n\
         AllowUsers sshuser\nChrootDirectory /jail\nForceCommand internal-sftp -u 0077\n\
         PermitTTY no\nDisableForwarding yes\nMaxAuthTries 3\nMaxSessions 1\n\
         MaxStartups 10:30:30\nSubsystem sftp internal-sftp\n"
    );
    let rule = "=".repeat(60);
    let banner = format!(
        "\n{rule}\n              TEMPORARY SFTP SERVER READY\n{rule}\n\
         SFTP password:       {pass}\n\
         Host key:            {fp}\n\
         Listening address:   {listen_text}\n\
         Host source folder:  {}\n\
         SFTP destination:    /data\n\
         SFTP username:       sshuser\n\
         Stop server:         press Ctrl-C\n{rule}\n\n",
        src.display()
    );

    // --- Launch ---
    // Block stop signals before creating anything a signal could leave behind.
    let set = block_signals()?;
    let mut template = env::temp_dir().join("rsftpc-XXXXXX").into_os_string().into_vec();
    template.push(0);
    if unsafe { libc::mkdtemp(template.as_mut_ptr().cast()) }.is_null() {
        return Err(last("create temporary directory"));
    }
    template.pop();
    let tmp = Temp(PathBuf::from(OsString::from_vec(template)));
    let server = Server { root: tmp.0.clone(), src, config, key, hash, banner, diag };
    launch(&server, ids, &set)
}

fn main() {
    let code = run().unwrap_or_else(|e| {
        eprintln!("rsftpc: {e}");
        1
    });
    process::exit(code)
}

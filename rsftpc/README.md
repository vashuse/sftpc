# rsftpc
**Rust port of `compat-sftpc.sh`**

`rsftpc` builds the same SFTP-only container as [`compat-sftpc.sh`](../compat-sftpc.sh), as a single binary. Namespaces, mounts, the host key and the password hash are done in Rust; the only external programs are `newuidmap`/`newgidmap` and the host's `sshd`.

## How It Works

* **Isolation:** `sshd` runs in new user, mount and PID namespaces on a tmpfs root, with only `/usr`, `/lib` and `/lib64` bound read-only from the host (it never copies a runtime with `ldd` as the script first tries). SFTP sessions see only `/data`.
* **Ownership:** `sshuser` maps to your UID, so uploaded files belong to you.
* **Least Privilege:** `sshd` keeps only the KILL, SETGID, SETUID and SYS_CHROOT capabilities, with `no_new_privs`.
* **Host Key:** Kept in `~/.local/state/sftpc/` and shared with the scripts, so clients see the same fingerprint. The password is new on every run.

## Prerequisites

* Unprivileged `user namespaces` enabled on the host.
* Configured `subuid` and `subgid` ranges (at least two IDs) for your user account.
* `newuidmap`/`newgidmap` (package `uidmap`) and `/usr/sbin/sshd`.
* An open, unfirewalled port above `1024`.

## Usage

```bash
cargo build --release
./target/release/rsftpc DIRECTORY [PORT [LISTEN_ADDRESS]]
```

The default is port 2222 on all interfaces. Log in as `sshuser` with the printed password; `DIRECTORY` appears as `/data`. Ctrl-C stops the server. `SFTP_DIAGNOSTICS=1` prints a namespace and mount report.

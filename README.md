# sftpc
**Lightweight SFTP-Only Container**

While there are several ways to run an SFTP server under a non-privileged cluster account (like running `sshd` directly, using `rclone`, or building a custom Apptainer/Docker image), `sftpc` builds a minimal, SFTP-only container around the host's own `sshd`, without root.

## Why Containerize?

* **Password Authentication:** Host `sshd` daemons on clusters typically enforce SSH keys and disable password logins. Running an isolated `sshd` instance inside a container allows password-based authentication without root access or altering system configs.
* **Zero Image Maintenance:** All required binaries are bound directly from the host, meaning security updates are handled automatically by your host's package manager.

## Variants

| | What it is |
|---|---|
| `sftpc.sh` | Bash script; needs util-linux >= 2.40 (`unshare --map-users`). |
| `compat-sftpc.sh` | The same server for older util-linux. |
| `rsftpc/` | Rust port of `compat-sftpc.sh`: one binary that needs only `newuidmap`/`newgidmap` and `sshd`. See [rsftpc/README.md](rsftpc/README.md). |

## Prerequisites

* Unprivileged `user namespaces` enabled on the host.
* Configured `subuid` and `subgid` ranges (at least two IDs) for your user account.
* `newuidmap`/`newgidmap` (package `uidmap`) and `/usr/sbin/sshd`.
* An open, unfirewalled port above `1024`.

## Usage

```bash
./sftpc.sh DIRECTORY [PORT [LISTEN_ADDRESS]]           # util-linux >= 2.40
./compat-sftpc.sh DIRECTORY [PORT [LISTEN_ADDRESS]]    # older util-linux

cargo build --release --manifest-path rsftpc/Cargo.toml
./rsftpc/target/release/rsftpc DIRECTORY [PORT [LISTEN_ADDRESS]]
```

The default is port 2222 on all interfaces. Log in as `sshuser` with the printed password; `DIRECTORY` appears as `/data`. Ctrl-C stops the server. `SFTP_DIAGNOSTICS=1` prints a namespace and mount report.

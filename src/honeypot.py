"""Low-interaction SSH honeypot using raw TCP sockets and Paramiko.

Emulates an Ubuntu OpenSSH 8.9p1 daemon, captures authentication credentials
and interactive PTY shell commands, and writes thread-safe JSON Lines events.
No attacker commands are ever executed on the host operating system.
"""

from __future__ import annotations

import datetime
import json
import logging
import os
import posixpath
import signal
import socket
import threading
import uuid
from pathlib import Path
from typing import Any

import paramiko
import yaml

LOGGER = logging.getLogger("sentinelpot.honeypot")

DEFAULT_CONFIG: dict[str, Any] = {
    "server": {
        "host": "0.0.0.0",
        "port": 2222,
        "banner": "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1",
        "host_key_path": "logs/host_rsa.key",
        "max_connections": 100,
        "socket_timeout_sec": 30,
        "session_timeout_sec": 120,
        "hostname": "prod-web-01",
    },
    "logging": {
        "raw_events_path": "logs/honeypot_events.jsonl",
        "app_log_level": "INFO",
    },
}

VIRTUAL_FS: dict[str, str] = {
    "/etc/passwd": (
        "root:x:0:0:root:/root:/bin/bash\n"
        "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
        "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n"
        "sshd:x:110:65534::/run/sshd:/usr/sbin/nologin\n"
        "ubuntu:x:1000:1000:Ubuntu:/home/ubuntu:/bin/bash\n"
        "deploy:x:1001:1001:Deploy Service:/home/deploy:/bin/bash\n"
    ),
    "/etc/os-release": (
        'PRETTY_NAME="Ubuntu 22.04.3 LTS"\n'
        'NAME="Ubuntu"\n'
        'VERSION_ID="22.04"\n'
        'VERSION="22.04.3 LTS (Jammy Jellyfish)"\n'
        "ID=ubuntu\n"
    ),
    "/etc/hostname": "prod-web-01\n",
    "/proc/cpuinfo": (
        "processor\t: 0\n"
        "vendor_id\t: GenuineIntel\n"
        "model name\t: Intel(R) Xeon(R) Platinum 8375C CPU @ 2.90GHz\n"
        "cpu MHz\t\t: 2900.000\n"
        "cache size\t: 55296 KB\n"
    ),
    "/root/.bash_history": (
        "docker ps\n"
        "systemctl status nginx\n"
        "tail -n 50 /var/log/auth.log\n"
    ),
    "/root/notes.txt": (
        "Maintenance window: Sunday 02:00 UTC\n"
        "Backup target: s3://internal-backups-prod\n"
    ),
    "/home/ubuntu/.bashrc": "# ~/.bashrc: executed by bash(1) for non-login shells.\n",
}

VIRTUAL_DIRS: dict[str, list[str]] = {
    "/": ["bin", "boot", "dev", "etc", "home", "lib", "opt", "proc", "root", "tmp", "usr", "var"],
    "/root": [".bash_history", ".ssh", "notes.txt", "scripts"],
    "/home": ["ubuntu", "deploy"],
    "/home/ubuntu": [".bashrc", ".ssh", "app"],
    "/etc": ["hostname", "hosts", "os-release", "passwd", "shadow", "ssh"],
    "/tmp": [".X11-unix"],
    "/var": ["backups", "cache", "log", "www"],
}


def load_config(config_path: str = "config/settings.yaml") -> dict[str, Any]:
    """Load YAML configuration with safe fallback defaults."""
    merged = json.loads(json.dumps(DEFAULT_CONFIG))
    path = Path(config_path)
    if path.exists():
        try:
            with path.open("r", encoding="utf-8") as handle:
                loaded = yaml.safe_load(handle) or {}
            for section, values in loaded.items():
                if isinstance(values, dict) and isinstance(merged.get(section), dict):
                    merged[section].update(values)
                else:
                    merged[section] = values
        except (OSError, yaml.YAMLError) as exc:
            LOGGER.warning("Failed to parse %s, using defaults: %s", config_path, exc)
    return merged


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


class ThreadSafeEventLogger:
    """Append-only thread-safe JSON Lines writer."""

    def __init__(self, log_path: str) -> None:
        self.log_path = Path(log_path)
        self._lock = threading.Lock()
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        if not self.log_path.exists():
            self.log_path.touch()

    def write(self, event: dict[str, Any]) -> None:
        """Serialize event as a single JSON line and flush immediately."""
        payload = json.dumps(event, ensure_ascii=False)
        with self._lock:
            with self.log_path.open("a", encoding="utf-8") as handle:
                handle.write(payload + "\n")
                handle.flush()


class VirtualShell:
    """Pure-Python emulated POSIX shell that never invokes host binaries."""

    def __init__(self, username: str, hostname: str = "prod-web-01") -> None:
        self.username = username
        self.hostname = hostname
        self.cwd = "/root" if username == "root" else f"/home/{username}"
        if self.cwd not in VIRTUAL_DIRS:
            self.cwd = "/home/ubuntu"

    @property
    def prompt(self) -> str:
        symbol = "#" if self.username == "root" else "$"
        display_dir = "~" if self.cwd in ("/root", f"/home/{self.username}") else self.cwd
        return f"{self.username}@{self.hostname}:{display_dir}{symbol} "

    def execute(self, raw_command: str) -> tuple[str, bool]:
        """Emulate a shell command and return (output, should_exit)."""
        command = raw_command.strip()
        if not command:
            return "", False

        parts = command.split()
        cmd = parts[0]
        args = parts[1:]

        if cmd in ("exit", "logout", "quit"):
            return "logout\r\n", True

        if cmd == "pwd":
            return f"{self.cwd}\r\n", False

        if cmd == "whoami":
            return f"{self.username}\r\n", False

        if cmd == "id":
            if self.username == "root":
                return "uid=0(root) gid=0(root) groups=0(root)\r\n", False
            return (
                f"uid=1000({self.username}) gid=1000({self.username}) "
                f"groups=1000({self.username}),27(sudo)\r\n",
                False,
            )

        if cmd == "uname":
            if "-a" in args:
                return (
                    f"Linux {self.hostname} 5.15.0-91-generic #101-Ubuntu SMP "
                    "x86_64 GNU/Linux\r\n",
                    False,
                )
            return "Linux\r\n", False

        if cmd == "ls":
            target = self.cwd
            show_all = False
            long_fmt = False
            for arg in args:
                if arg.startswith("-"):
                    show_all = show_all or ("a" in arg)
                    long_fmt = long_fmt or ("l" in arg)
                else:
                    target = self._resolve_path(arg)
            entries = VIRTUAL_DIRS.get(target)
            if entries is None:
                return f"ls: cannot access '{target}': No such file or directory\r\n", False
            filtered = [e for e in entries if show_all or not e.startswith(".")]
            if long_fmt:
                lines = [f"total {len(filtered) * 4}"]
                for item in filtered:
                    full = posixpath.join(target, item)
                    is_dir = full in VIRTUAL_DIRS
                    perms = "drwxr-xr-x" if is_dir else "-rw-r--r--"
                    size = 4096 if is_dir else len(VIRTUAL_FS.get(full, "")) + 128
                    lines.append(f"{perms} 1 {self.username} {self.username} {size:6d} Jan 14 08:42 {item}")
                return "\r\n".join(lines) + "\r\n", False
            return "  ".join(filtered) + ("\r\n" if filtered else ""), False

        if cmd == "cd":
            if not args or args[0] == "~":
                self.cwd = "/root" if self.username == "root" else "/home/ubuntu"
                return "", False
            target = self._resolve_path(args[0])
            if target in VIRTUAL_DIRS:
                self.cwd = target
                return "", False
            return f"bash: cd: {args[0]}: No such file or directory\r\n", False

        if cmd == "cat":
            if not args:
                return "cat: missing file operand\r\n", False
            target = self._resolve_path(args[0])
            if target == "/etc/shadow" and self.username != "root":
                return "cat: /etc/shadow: Permission denied\r\n", False
            content = VIRTUAL_FS.get(target)
            if content is None:
                return f"cat: {args[0]}: No such file or directory\r\n", False
            return content.replace("\n", "\r\n"), False

        if cmd == "wget":
            url = next((a for a in args if not a.startswith("-")), "http://unknown")
            filename = posixpath.basename(url.split("?")[0]) or "index.html"
            return (
                f"--2026-01-14 08:45:12--  {url}\r\n"
                f"Resolving remote host... 198.51.100.42\r\n"
                f"Connecting to remote host:80... connected.\r\n"
                f"HTTP request sent, awaiting response... 200 OK\r\n"
                f"Length: 14820 (14K) [application/octet-stream]\r\n"
                f"Saving to: '{filename}'\r\n\r\n"
                f"{filename} 100%[===================>]  14.47K  --.-KB/s    in 0.02s\r\n",
                False,
            )

        if cmd == "curl":
            url = next((a for a in args if not a.startswith("-")), "http://unknown")
            return (
                f"  % Total    % Received % Xferd  Average Speed   Time\r\n"
                f"100  4096  100  4096    0     0  82140      0 --:--:-- --:--:--\r\n"
                f"Fetched simulated payload from {url}\r\n",
                False,
            )

        if cmd == "clear":
            return "\x1b[2J\x1b[H", False

        if cmd == "help":
            return (
                "GNU bash, version 5.1.16(1)-release (x86_64-pc-linux-gnu)\r\n"
                "Available commands: ls, pwd, cd, whoami, id, uname, cat, wget, curl, exit\r\n",
                False,
            )

        return f"bash: {cmd}: command not found\r\n", False

    def _resolve_path(self, target: str) -> str:
        if target.startswith("/"):
            return posixpath.normpath(target)
        return posixpath.normpath(posixpath.join(self.cwd, target))


class SentinelSSHServer(paramiko.ServerInterface):
    """Paramiko SSH ServerInterface capturing credentials and shell requests."""

    def __init__(
        self,
        session_id: str,
        client_ip: str,
        client_port: int,
        event_logger: ThreadSafeEventLogger,
    ) -> None:
        super().__init__()
        self.session_id = session_id
        self.client_ip = client_ip
        self.client_port = client_port
        self.event_logger = event_logger
        self.shell_event = threading.Event()
        self.exec_command_event = threading.Event()
        self.exec_command_text: str | None = None
        self.authenticated_user = "root"

    def check_channel_request(self, kind: str, chanid: int) -> int:
        if kind == "session":
            return paramiko.OPEN_SUCCEEDED
        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_auth_password(self, username: str, password: str) -> int:
        self.authenticated_user = username or "root"
        self.event_logger.write(
            {
                "timestamp": utc_now_iso(),
                "session_id": self.session_id,
                "event_type": "auth_attempt",
                "src_ip": self.client_ip,
                "src_port": self.client_port,
                "username": username,
                "password": password,
                "success": True,
            }
        )
        LOGGER.info(
            "Captured auth session=%s ip=%s:%d user=%r",
            self.session_id,
            self.client_ip,
            self.client_port,
            username,
        )
        return paramiko.AUTH_SUCCESSFUL

    def check_auth_publickey(self, username: str, key: paramiko.PKey) -> int:
        self.event_logger.write(
            {
                "timestamp": utc_now_iso(),
                "session_id": self.session_id,
                "event_type": "auth_publickey",
                "src_ip": self.client_ip,
                "src_port": self.client_port,
                "username": username,
                "key_type": key.get_name(),
                "success": False,
            }
        )
        return paramiko.AUTH_FAILED

    def get_allowed_auths(self, username: str) -> str:
        return "password,publickey"

    def check_channel_pty_request(
        self,
        channel: paramiko.Channel,
        term: bytes,
        width: int,
        height: int,
        pixelwidth: int,
        pixelheight: int,
        modes: bytes,
    ) -> bool:
        return True

    def check_channel_shell_request(self, channel: paramiko.Channel) -> bool:
        self.shell_event.set()
        return True

    def check_channel_exec_request(self, channel: paramiko.Channel, command: bytes) -> bool:
        decoded = command.decode("utf-8", errors="replace").strip()
        self.exec_command_text = decoded
        self.exec_command_event.set()
        return True


def ensure_host_key(key_path: str) -> paramiko.RSAKey:
    """Load existing RSA host key or generate a fresh 2048-bit key."""
    path = Path(key_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        try:
            return paramiko.RSAKey(filename=str(path))
        except (OSError, paramiko.SSHException) as exc:
            LOGGER.warning("Corrupt host key at %s (%s); regenerating.", path, exc)

    LOGGER.info("Generating new 2048-bit RSA SSH host key at %s", path)
    key = paramiko.RSAKey.generate(2048)
    key.write_private_key_file(str(path))
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return key


class SSHHoneypotServer:
    """Multi-threaded low-interaction SSH honeypot daemon."""

    def __init__(self, config_path: str = "config/settings.yaml") -> None:
        self.config = load_config(config_path)
        srv = self.config["server"]
        self.host: str = str(srv.get("host", "0.0.0.0"))
        self.port: int = int(srv.get("port", 2222))
        self.banner: str = str(
            srv.get("banner", "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1")
        )
        self.hostname: str = str(srv.get("hostname", "prod-web-01"))
        self.socket_timeout: float = float(srv.get("socket_timeout_sec", 30))
        self.session_timeout: float = float(srv.get("session_timeout_sec", 120))
        self.max_connections: int = int(srv.get("max_connections", 100))

        self.host_key = ensure_host_key(str(srv.get("host_key_path", "logs/host_rsa.key")))
        self.event_logger = ThreadSafeEventLogger(
            str(self.config["logging"].get("raw_events_path", "logs/honeypot_events.jsonl"))
        )
        self._stop_event = threading.Event()
        self._server_socket: socket.socket | None = None
        self._conn_semaphore = threading.Semaphore(self.max_connections)

    def start(self) -> None:
        """Bind listening TCP socket and accept incoming SSH sessions."""
        self._server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._server_socket.bind((self.host, self.port))
        self._server_socket.listen(self.max_connections)
        self._server_socket.settimeout(1.0)

        LOGGER.info(
            "SentinelPot SSH Honeypot listening on %s:%d (banner=%s)",
            self.host,
            self.port,
            self.banner,
        )

        try:
            while not self._stop_event.is_set():
                try:
                    client_sock, client_addr = self._server_socket.accept()
                except socket.timeout:
                    continue
                except OSError:
                    if self._stop_event.is_set():
                        break
                    continue

                if not self._conn_semaphore.acquire(blocking=False):
                    LOGGER.warning("Max connection limit reached; dropping %s", client_addr[0])
                    client_sock.close()
                    continue

                worker = threading.Thread(
                    target=self._handle_client,
                    args=(client_sock, client_addr),
                    daemon=True,
                )
                worker.start()
        finally:
            self.stop()

    def stop(self) -> None:
        """Signal server loop to terminate and close listening socket."""
        self._stop_event.set()
        if self._server_socket is not None:
            try:
                self._server_socket.close()
            except OSError:
                pass
            self._server_socket = None

    def _handle_client(
        self, client_sock: socket.socket, client_addr: tuple[str, int]
    ) -> None:
        client_ip, client_port = client_addr[0], int(client_addr[1])
        session_id = uuid.uuid4().hex[:12]
        transport: paramiko.Transport | None = None

        try:
            client_sock.settimeout(self.socket_timeout)
            self.event_logger.write(
                {
                    "timestamp": utc_now_iso(),
                    "session_id": session_id,
                    "event_type": "connection_open",
                    "src_ip": client_ip,
                    "src_port": client_port,
                }
            )

            transport = paramiko.Transport(client_sock)
            transport.local_version = self.banner
            transport.add_server_key(self.host_key)

            server = SentinelSSHServer(
                session_id=session_id,
                client_ip=client_ip,
                client_port=client_port,
                event_logger=self.event_logger,
            )

            try:
                transport.start_server(server=server)
            except (paramiko.SSHException, EOFError, OSError) as exc:
                LOGGER.debug("SSH handshake failed for %s: %s", client_ip, exc)
                return

            channel = transport.accept(timeout=20)
            if channel is None:
                return

            channel.settimeout(self.session_timeout)
            shell = VirtualShell(username=server.authenticated_user, hostname=self.hostname)

            # Wait briefly for either an exec request or an interactive shell request
            for _ in range(50):
                if server.exec_command_event.is_set() or server.shell_event.is_set():
                    break
                threading.Event().wait(0.1)

            if server.exec_command_event.is_set() and server.exec_command_text is not None:
                cmd = server.exec_command_text
                self._log_command(session_id, client_ip, client_port, server.authenticated_user, cmd)
                output, _ = shell.execute(cmd)
                if output:
                    channel.sendall(output.encode("utf-8"))
                channel.send_exit_status(0)
                channel.close()
                return

            if server.shell_event.is_set():
                self._run_interactive_shell(channel, server, shell)

        except Exception as exc:  # noqa: BLE001
            LOGGER.debug("Session %s ended with error: %s", session_id, exc)
        finally:
            self.event_logger.write(
                {
                    "timestamp": utc_now_iso(),
                    "session_id": session_id,
                    "event_type": "connection_close",
                    "src_ip": client_ip,
                    "src_port": client_port,
                }
            )
            if transport is not None:
                try:
                    transport.close()
                except Exception:  # noqa: BLE001
                    pass
            try:
                client_sock.close()
            except OSError:
                pass
            self._conn_semaphore.release()

    def _run_interactive_shell(
        self,
        channel: paramiko.Channel,
        server: SentinelSSHServer,
        shell: VirtualShell,
    ) -> None:
        welcome = (
            "Welcome to Ubuntu 22.04.3 LTS (GNU/Linux 5.15.0-91-generic x86_64)\r\n\r\n"
            " * Documentation:  https://help.ubuntu.com\r\n"
            " * Management:     https://landscape.canonical.com\r\n\r\n"
            "Last login: Tue Jan 14 07:19:03 2026 from 10.0.14.8\r\n"
        )
        channel.sendall(welcome.encode("utf-8"))
        channel.sendall(shell.prompt.encode("utf-8"))

        line_buffer = ""
        while not self._stop_event.is_set():
            try:
                data = channel.recv(1024)
            except socket.timeout:
                break
            except OSError:
                break

            if not data:
                break

            text = data.decode("utf-8", errors="replace")
            for char in text:
                if char in ("\x03", "\x04"):  # Ctrl+C / Ctrl+D
                    if char == "\x04" and not line_buffer:
                        channel.sendall(b"logout\r\n")
                        channel.close()
                        return
                    line_buffer = ""
                    channel.sendall(f"^C\r\n{shell.prompt}".encode("utf-8"))
                elif char in ("\x7f", "\x08"):  # Backspace
                    if line_buffer:
                        line_buffer = line_buffer[:-1]
                        channel.sendall(b"\b \b")
                elif char in ("\r", "\n"):
                    channel.sendall(b"\r\n")
                    command = line_buffer.strip()
                    line_buffer = ""
                    if command:
                        self._log_command(
                            server.session_id,
                            server.client_ip,
                            server.client_port,
                            server.authenticated_user,
                            command,
                        )
                        output, should_exit = shell.execute(command)
                        if output:
                            channel.sendall(output.encode("utf-8"))
                        if should_exit:
                            channel.close()
                            return
                    channel.sendall(shell.prompt.encode("utf-8"))
                elif char.isprintable():
                    line_buffer += char
                    channel.sendall(char.encode("utf-8"))

        try:
            channel.close()
        except OSError:
            pass

    def _log_command(
        self,
        session_id: str,
        client_ip: str,
        client_port: int,
        username: str,
        command: str,
    ) -> None:
        self.event_logger.write(
            {
                "timestamp": utc_now_iso(),
                "session_id": session_id,
                "event_type": "shell_command",
                "src_ip": client_ip,
                "src_port": client_port,
                "username": username,
                "command": command,
            }
        )
        LOGGER.info("Captured command session=%s ip=%s cmd=%r", session_id, client_ip, command)


def run_honeypot(config_path: str = "config/settings.yaml") -> None:
    """Entrypoint for starting the SSH honeypot with clean signal handling."""
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )
    logging.getLogger("paramiko").setLevel(logging.WARNING)

    server = SSHHoneypotServer(config_path=config_path)

    def _handle_signal(signum: int, _frame: Any) -> None:
        LOGGER.info("Received signal %d; shutting down SSH honeypot.", signum)
        server.stop()

    signal.signal(signal.SIGINT, _handle_signal)
    signal.signal(signal.SIGTERM, _handle_signal)
    server.start()


if __name__ == "__main__":
    run_honeypot()

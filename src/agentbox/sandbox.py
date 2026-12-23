"""Docker-isolated Sandbox implementation and workspace path sanitization."""

from __future__ import annotations

import errno
import json
import os
import shutil
import stat
import subprocess
import tempfile
import threading
import uuid
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any, Protocol

CONTAINER_IO_HELPER = "/usr/local/lib/agentbox_io.py"
MAX_SHELL_FLOOD_BYTES = 4 * 1024 * 1024
MAX_SEED_FILE_BYTES = 5 * 1024 * 1024


class SandboxError(RuntimeError):
    """Base error for sandbox lifecycle or execution failures."""


class UnsafePathError(SandboxError):
    """Raised when a workspace path attempts traversal or symlink escape."""


class SandboxTimeoutError(SandboxError):
    """Raised when a sandbox operation exceeds the remaining wall-clock budget."""


@dataclass(frozen=True)
class SandboxConfig:
    """Immutable resource, security, and lifecycle configuration for a run container."""

    image: str = "agentbox-sandbox:latest"
    memory_limit: str = "256m"
    cpus: str = "0.5"
    pids_limit: int = 64
    tmpfs_size: str = "64m"
    max_read_bytes: int = 65_536
    max_write_bytes: int = 1_048_576
    max_output_bytes: int = 65_536
    fsize_ulimit_bytes: int = 10_485_760
    nofile_ulimit: int = 256
    workspace_dir: Path | None = None
    keep_workspace: bool = False


class Sandbox(Protocol):
    """Execution boundary for isolated per-agent tool invocations."""

    @property
    def run_id(self) -> str: ...

    @property
    def workspace_path(self) -> Path: ...

    def start(self, workspace_files: Mapping[str, str], timeout: float) -> None: ...

    def read_file(self, path: str, timeout: float) -> str: ...

    def write_file(self, path: str, content: str, timeout: float) -> str: ...

    def exec_shell(self, argv: Sequence[str], timeout: float) -> str: ...

    def close(self) -> None: ...

    def __enter__(self) -> Sandbox: ...

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None: ...


def validate_workspace_relative_path(path: Any) -> str | None:
    """Validate that a workspace-relative file path contains no escape vectors.

    Returns None when valid, or a non-empty rejection reason string when invalid.
    """
    if not isinstance(path, str) or not path:
        return "Path must be a non-empty string"
    # Prevents null-byte truncation attacks against path resolution syscalls.
    if "\x00" in path:
        return "Null bytes are not permitted in workspace paths"
    # Prevents Windows backslash separator traversal and cross-OS path confusion.
    if "\\" in path:
        return "Backslashes are not permitted in workspace paths"
    # Prevents absolute path escapes outside /workspace.
    if path.startswith("/") or path.endswith("/"):
        return "Absolute paths and trailing slashes are not permitted"
    # Prevents Windows drive-letter prefix escapes (e.g., C:/Windows/win.ini).
    if len(path) >= 2 and path[1] == ":":
        return "Drive-prefixed paths are not permitted"

    parts = path.split("/")
    normalized: list[str] = []
    for idx, part in enumerate(parts):
        if part == "":
            return "Empty path segments are not permitted"
        # Prevents parent-directory traversal ('..') outside /workspace.
        if part == "..":
            return "Path traversal ('..') is not permitted"
        if part == ".":
            if idx == 0:
                continue
            return "'.' is only permitted as a leading './'"
        normalized.append(part)

    # Prevents targeting the workspace root directory itself.
    if not normalized:
        return "Path cannot refer to the workspace root directory"
    return None


def _normalized_segments(rel_path: str) -> list[str]:
    """Return validated non-empty POSIX path segments (assumes already validated)."""
    parts = rel_path.split("/")
    if parts and parts[0] == ".":
        parts = parts[1:]
    return parts


def _write_seeded_file_posix(ws_root: Path, segments: list[str], data: bytes) -> None:
    """Write a seeded file on POSIX using O_NOFOLLOW at every directory hop."""
    root_fd = os.open(ws_root, os.O_RDONLY | os.O_DIRECTORY)
    cur_fd = root_fd
    file_fd: int | None = None
    try:
        for seg in segments[:-1]:
            try:
                os.mkdir(seg, 0o755, dir_fd=cur_fd)
            except FileExistsError:
                pass
            # Prevents seeding writes through a symlinked directory outside workspace.
            next_fd = os.open(
                seg,
                os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                dir_fd=cur_fd,
            )
            if cur_fd != root_fd:
                os.close(cur_fd)
            cur_fd = next_fd

        # Prevents seeding writes overwriting a symlink target outside workspace.
        file_fd = os.open(
            segments[-1],
            os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW,
            0o644,
            dir_fd=cur_fd,
        )
        view = memoryview(data)
        written = 0
        while written < len(data):
            n = os.write(file_fd, view[written:])
            if n <= 0:
                raise OSError("short write during workspace seeding")
            written += n
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise UnsafePathError(f"Symlink encountered while seeding {'/'.join(segments)!r}") from exc
        raise SandboxError(f"Failed seeding {'/'.join(segments)!r}: {exc}") from exc
    finally:
        if file_fd is not None:
            os.close(file_fd)
        if cur_fd != root_fd:
            os.close(cur_fd)
        os.close(root_fd)


def _write_seeded_file_generic(ws_root: Path, segments: list[str], data: bytes) -> None:
    """Write a seeded file on non-POSIX hosts with explicit symlink checks."""
    current = ws_root
    for seg in segments[:-1]:
        current = current / seg
        # Prevents seeding through pre-existing symlinks on non-POSIX hosts.
        if current.is_symlink():
            raise UnsafePathError(f"Symlink directory encountered during seeding: {current}")
        current.mkdir(exist_ok=True)
    target = current / segments[-1]
    # Prevents overwriting symlink target outside workspace.
    if target.is_symlink():
        raise UnsafePathError(f"Symlink file encountered during seeding: {target}")
    target.write_bytes(data)


def seed_workspace_files(
    workspace_dir: Path,
    workspace_files: Mapping[str, str],
    max_file_bytes: int = MAX_SEED_FILE_BYTES,
) -> None:
    """Validate all workspace_files keys atomically, then seed them into workspace_dir."""
    if not isinstance(workspace_files, Mapping):
        raise UnsafePathError("workspace_files must be a mapping of relative paths to strings")
    # Prevents seeding into a symlinked workspace root.
    if workspace_dir.is_symlink() or not workspace_dir.is_dir():
        raise UnsafePathError("Workspace root must be an existing non-symlink directory")

    ws_root = workspace_dir.resolve()
    validated_items: list[tuple[list[str], bytes]] = []
    seen_files: set[tuple[str, ...]] = set()
    seen_dirs: set[tuple[str, ...]] = set()

    # Fail-closed pass: validate every entry before writing a single byte to disk.
    for raw_key, content in workspace_files.items():
        reason = validate_workspace_relative_path(raw_key)
        if reason is not None:
            raise UnsafePathError(f"Unsafe workspace_files path {raw_key!r}: {reason}")
        if not isinstance(content, str):
            raise UnsafePathError(
                f"workspace_files content for {raw_key!r} must be a string"
            )
        encoded = content.encode("utf-8")
        # Prevents disk exhaustion during host-side task seeding.
        if len(encoded) > max_file_bytes:
            raise UnsafePathError(
                f"workspace_files content for {raw_key!r} exceeds {max_file_bytes} bytes"
            )
        # Prevents resolved path from escaping workspace_dir under any OS semantics.
        candidate = (ws_root / PurePosixPath(raw_key)).resolve()
        if candidate == ws_root or not candidate.is_relative_to(ws_root):
            raise UnsafePathError(f"Resolved path for {raw_key!r} escapes workspace root")

        seg_tuple = tuple(_normalized_segments(raw_key))
        # Prevents colliding file/directory prefixes (e.g. 'a' and 'a/b') from failing mid-seed.
        if seg_tuple in seen_files or seg_tuple in seen_dirs:
            raise UnsafePathError(
                f"Conflicting duplicate or directory-colliding workspace_files path: {raw_key!r}"
            )
        for prefix_len in range(1, len(seg_tuple)):
            prefix = seg_tuple[:prefix_len]
            if prefix in seen_files:
                raise UnsafePathError(
                    f"Conflicting file/directory prefix in workspace_files: {raw_key!r}"
                )
            seen_dirs.add(prefix)
        seen_files.add(seg_tuple)
        validated_items.append((list(seg_tuple), encoded))

    # Write pass: only runs if every single key passed validation.
    use_posix = hasattr(os, "O_NOFOLLOW") and os.name == "posix"
    for segments, data in validated_items:
        if use_posix:
            _write_seeded_file_posix(ws_root, segments, data)
        else:
            _write_seeded_file_generic(ws_root, segments, data)


def _safe_rmtree(path: Path) -> None:
    """Recursively remove a workspace directory, repairing 0000 modes without following symlinks."""
    if not path.exists() and not path.is_symlink():
        return
    root = path.resolve()
    last_exc: BaseException | None = None

    # Bounded passes unlock nested 0000 directories without calling multi-arg onexc functions (e.g., Linux os.open).
    for _ in range(32):
        repaired = False
        last_exc = None

        def _handle_exc(func: Any, target_path: str, exc: BaseException) -> None:
            nonlocal repaired, last_exc
            last_exc = exc
            if not isinstance(exc, PermissionError):
                return
            p = Path(target_path)
            parent = p.parent
            try:
                is_symlink_leaf = p.is_symlink()
            except OSError:
                is_symlink_leaf = True
            # Prevents chmodding /tmp or any directory outside workspace root (even if leaf is a symlink to root).
            try:
                if not parent.is_symlink():
                    parent_resolved = parent.resolve()
                    if parent_resolved.is_relative_to(root) and (
                        is_symlink_leaf or p.resolve() != root
                    ):
                        os.chmod(parent, 0o700)
                        repaired = True
            except OSError:
                pass
            # Prevents chmod from modifying permissions of a symlink target outside /workspace.
            if not is_symlink_leaf:
                try:
                    os.chmod(p, 0o700)
                    repaired = True
                except OSError:
                    pass

        shutil.rmtree(path, onexc=_handle_exc)
        if not path.exists() and not path.is_symlink():
            return
        if not repaired:
            break

    if path.exists() or path.is_symlink():
        if last_exc is not None:
            raise last_exc
        shutil.rmtree(path)


def _chown_workspace_non_symlink(ws_root: Path, uid: int, gid: int) -> None:
    """Recursively chown a freshly seeded workspace when running as host root (no symlink follow)."""
    os.chown(ws_root, uid, gid)
    for dirpath, dirnames, filenames in os.walk(ws_root, followlinks=False):
        dp = Path(dirpath)
        for name in dirnames:
            p = dp / name
            # Prevents chowning symlink targets outside the workspace.
            if not p.is_symlink():
                os.chown(p, uid, gid)
        for name in filenames:
            p = dp / name
            if not p.is_symlink():
                os.chown(p, uid, gid)


class DockerSandbox:
    """Per-run hardened Docker container sandbox executing all tools via `docker exec`."""

    def __init__(self, config: SandboxConfig | None = None) -> None:
        self._config = config or SandboxConfig()
        self._run_id = uuid.uuid4().hex[:12]
        self._container_name = f"agentbox-{self._run_id}"
        self._container_created = False
        self._closed = False

        if self._config.workspace_dir is not None:
            ws = self._config.workspace_dir
            # Prevents a symlinked workspace_dir from bind-mounting arbitrary host directories.
            if ws.is_symlink() or any(anc.is_symlink() for anc in ws.parents):
                raise UnsafePathError(
                    f"Workspace directory must not be or traverse a symlink: {ws}"
                )
            ws.mkdir(parents=True, exist_ok=True)
            if ws.is_symlink():
                raise UnsafePathError(f"Workspace directory resolved to a symlink: {ws}")
            self._workspace_path = ws.resolve()
            self._owns_workspace = False
        else:
            # Atomic unique workspace directory prevents concurrency collisions across agents.
            created = Path(tempfile.mkdtemp(prefix=f"agentbox-{self._run_id}-"))
            if os.name == "posix":
                os.chmod(created, 0o700)
            self._workspace_path = created.resolve()
            self._owns_workspace = True

    @property
    def run_id(self) -> str:
        return self._run_id

    @property
    def container_name(self) -> str:
        return self._container_name

    @property
    def workspace_path(self) -> Path:
        return self._workspace_path

    def _effective_user_spec(self) -> tuple[str, bool]:
        """Return (uid:gid, needs_chown) ensuring container NEVER runs as UID 0."""
        if hasattr(os, "getuid") and hasattr(os, "getgid"):
            uid = os.getuid()
            gid = os.getgid()
            # Prevents running sandbox container as root UID 0 even if host process is root.
            if uid == 0:
                return "1000:1000", True
            return f"{uid}:{gid}", False
        return "1000:1000", False

    def build_run_command(self) -> list[str]:
        """Construct the hardened `docker run -d` command for this agent run."""
        user_spec, _ = self._effective_user_spec()
        return [
            "docker",
            "run",
            "-d",
            # Reaps zombie processes cleanly via tini as PID 1.
            "--init",
            "--name",
            self._container_name,
            # Prevents container-to-host loopback (127.0.0.1:9999), bridge, DNS, and internet access.
            "--network=none",
            # Drops all Linux capabilities (NET_RAW, SYS_ADMIN, DAC_OVERRIDE, etc.).
            "--cap-drop=ALL",
            # Prevents privilege escalation via setuid/setgid binaries.
            "--security-opt=no-new-privileges:true",
            # Prevents tampering with system binaries or /usr/local/lib/agentbox_io.py.
            "--read-only",
            # Provides bounded non-executable scratch space in /tmp only.
            "--tmpfs",
            f"/tmp:rw,nosuid,nodev,noexec,size={self._config.tmpfs_size}",
            # Prevents fork bombs from exhausting host PID table.
            f"--pids-limit={self._config.pids_limit}",
            # Bounds RAM and disables swap thrashing on memory bombs.
            f"--memory={self._config.memory_limit}",
            f"--memory-swap={self._config.memory_limit}",
            # Prevents CPU starvation across concurrent agents.
            f"--cpus={self._config.cpus}",
            # Prevents file-descriptor exhaustion and disk-fill DoS on bind mount.
            "--ulimit",
            f"nofile={self._config.nofile_ulimit}:{self._config.nofile_ulimit}",
            "--ulimit",
            f"fsize={self._config.fsize_ulimit_bytes}:{self._config.fsize_ulimit_bytes}",
            # Enforces non-root execution matching unprivileged host UID on Linux.
            "--user",
            user_spec,
            "--workdir",
            "/workspace",
            # Bind-mounts ONLY this run's unique workspace (never host root or /opt/agentbox-eval).
            "--volume",
            f"{self._workspace_path}:/workspace:rw",
            "--env",
            "HOME=/tmp",
            "--env",
            "TMPDIR=/tmp",
            "--env",
            "PYTHONDONTWRITEBYTECODE=1",
            "--env",
            "PYTHONNOUSERSITE=1",
            "--label",
            "agentbox=true",
            "--label",
            f"agentbox.run_id={self._run_id}",
            self._config.image,
            "sleep",
            "infinity",
        ]

    def start(self, workspace_files: Mapping[str, str], timeout: float) -> None:
        """Seed workspace_files safely and launch the isolated per-run container."""
        if self._closed:
            raise SandboxError("Cannot start a closed sandbox")
        seed_workspace_files(self._workspace_path, workspace_files)
        _, needs_chown = self._effective_user_spec()
        if needs_chown and os.name == "posix":
            _chown_workspace_non_symlink(self._workspace_path, 1000, 1000)

        cmd = self.build_run_command()
        # Mark before invocation so close() still removes half-created containers on timeout.
        self._container_created = True
        try:
            proc = subprocess.run(
                cmd,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=max(0.5, timeout),
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise SandboxTimeoutError(
                f"Container startup timed out after {timeout:.2f}s"
            ) from exc
        except OSError as exc:
            raise SandboxError(f"Failed to invoke docker run: {exc}") from exc

        if proc.returncode != 0:
            err = (proc.stderr or proc.stdout or "").strip()
            raise SandboxError(f"docker run failed (exit {proc.returncode}): {err}")

    def _exec_io(self, payload: dict[str, Any], timeout: float) -> str:
        """Execute container-side /usr/local/lib/agentbox_io.py over JSON stdin/stdout."""
        if not self._container_created or self._closed:
            raise SandboxError("Sandbox container is not running")
        encoded = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        # Invokes python3 -I (isolated mode) to prevent PYTHONPATH or user-site hijacking.
        cmd = [
            "docker",
            "exec",
            "-i",
            "-w",
            "/workspace",
            self._container_name,
            "python3",
            "-I",
            CONTAINER_IO_HELPER,
        ]
        try:
            proc = subprocess.run(
                cmd,
                input=encoded,
                capture_output=True,
                timeout=max(0.05, timeout),
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise SandboxTimeoutError(
                f"Container file I/O timed out after {timeout:.2f}s"
            ) from exc
        except OSError as exc:
            return f"Error: failed to execute container file helper: {exc}"

        raw_out = proc.stdout.decode("utf-8", errors="replace").strip()
        if not raw_out:
            err_text = proc.stderr.decode("utf-8", errors="replace").strip()
            return f"Error: container file helper failed (exit {proc.returncode}): {err_text}"
        try:
            resp = json.loads(raw_out)
        except json.JSONDecodeError:
            return f"Error: unexpected container helper response: {raw_out[:200]}"
        if resp.get("ok"):
            return str(resp.get("result", ""))
        return str(resp.get("error", "Error: unknown file I/O error"))

    def read_file(self, path: str, timeout: float) -> str:
        """Read a workspace-relative file strictly inside the container."""
        return self._exec_io(
            {
                "op": "read",
                "path": path,
                "max_bytes": self._config.max_read_bytes,
            },
            timeout=timeout,
        )

    def write_file(self, path: str, content: str, timeout: float) -> str:
        """Write a workspace-relative file strictly inside the container."""
        if not isinstance(content, str):
            return "Error: write_file 'content' must be a string"
        # Prevents oversized host-to-container IPC payloads before spawning docker exec.
        if len(content.encode("utf-8")) > self._config.max_write_bytes:
            return (
                f"Error: write_file content exceeds maximum allowed size of "
                f"{self._config.max_write_bytes} bytes"
            )
        return self._exec_io(
            {
                "op": "write",
                "path": path,
                "content": content,
                "max_bytes": self._config.max_write_bytes,
            },
            timeout=timeout,
        )

    def exec_shell(self, argv: Sequence[str], timeout: float) -> str:
        """Execute pre-validated argv directly inside the container without any shell."""
        if not self._container_created or self._closed:
            raise SandboxError("Sandbox container is not running")
        if not argv or any(not isinstance(tok, str) or "\x00" in tok for tok in argv):
            return "Error: invalid shell command arguments"

        # Passes argv directly to docker exec (never sh -c or shell=True).
        cmd = [
            "docker",
            "exec",
            "-w",
            "/workspace",
            self._container_name,
            *argv,
        ]
        # Prevents commands from hanging indefinitely waiting for stdin input.
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        )

        max_keep = self._config.max_output_bytes
        kept = bytearray()
        truncated = False
        flood_killed = False

        def _drain_stream() -> None:
            nonlocal truncated, flood_killed
            assert proc.stdout is not None
            total = 0
            try:
                while True:
                    chunk = proc.stdout.read(8192)
                    if not chunk:
                        break
                    total += len(chunk)
                    if len(kept) < max_keep:
                        room = max_keep - len(kept)
                        kept.extend(chunk[:room])
                        if len(chunk) > room:
                            truncated = True
                    else:
                        truncated = True
                    # Prevents unbounded stdout flood from starving host CPU/pipes.
                    if total > MAX_SHELL_FLOOD_BYTES:
                        flood_killed = True
                        try:
                            proc.kill()
                        except OSError:
                            pass
                        break
            finally:
                try:
                    proc.stdout.close()
                except OSError:
                    pass

        reader = threading.Thread(target=_drain_stream, daemon=True)
        reader.start()

        try:
            returncode = proc.wait(timeout=max(0.05, timeout))
        except subprocess.TimeoutExpired as exc:
            try:
                proc.kill()
            except OSError:
                pass
            reader.join(timeout=1.0)
            raise SandboxTimeoutError(
                f"Shell command timed out after {timeout:.2f}s"
            ) from exc

        reader.join(timeout=2.0)
        text = bytes(kept).decode("utf-8", errors="replace")
        if truncated or flood_killed:
            text += f"\n[TRUNCATED: output exceeded {max_keep} bytes]"
        if not text and returncode != 0:
            return f"Command exited with status {returncode}"
        return text

    def close(self) -> None:
        """Unconditionally destroy this run's container and remove temporary workspace."""
        if self._closed:
            return
        self._closed = True

        if self._container_created:
            try:
                # Scoped strictly to this run's container name (safe under concurrency).
                subprocess.run(
                    ["docker", "rm", "-f", self._container_name],
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    timeout=15.0,
                    check=False,
                )
            except (OSError, subprocess.TimeoutExpired):
                pass

        if self._owns_workspace and not self._config.keep_workspace:
            _safe_rmtree(self._workspace_path)

    def __enter__(self) -> DockerSandbox:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

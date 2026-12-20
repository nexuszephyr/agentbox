#!/usr/bin/env python3
"""Immutable container-side file I/O helper for AgentBox.

Installed at /usr/local/lib/agentbox_io.py on the container's read-only rootfs.
Reads a single UTF-8 JSON request from stdin and writes a single JSON response
to stdout. All path traversal and symlink checks execute strictly inside the
container against /workspace using O_NOFOLLOW directory-descriptor walks.
"""

from __future__ import annotations

import errno
import json
import os
import stat
import sys
from typing import Any

WORKSPACE_ROOT = "/workspace"
# 8 MiB ceiling accommodates RFC 8259 \u00XX JSON escaping on any <= 1 MiB UTF-8 write.
MAX_REQUEST_BYTES = 8 * 1024 * 1024
DEFAULT_MAX_READ_BYTES = 65_536
DEFAULT_MAX_WRITE_BYTES = 1_048_576


def _parse_relative_segments(raw_path: Any) -> tuple[list[str] | None, str | None]:
    """Validate workspace-relative path and return safe path segments."""
    if not isinstance(raw_path, str) or not raw_path:
        return None, "Error: path must be a non-empty string"
    # Prevents null-byte truncation attacks against OS path syscalls.
    if "\x00" in raw_path:
        return None, "Error: null bytes are not permitted in path"
    # Prevents backslash separator confusion and Windows-style traversal.
    if "\\" in raw_path:
        return None, "Error: backslashes are not permitted in path"
    # Prevents absolute path escapes outside /workspace.
    if raw_path.startswith("/") or raw_path.endswith("/"):
        return None, "Error: path must be a relative file path inside /workspace"
    if len(raw_path) >= 2 and raw_path[1] == ":":
        return None, "Error: drive-prefixed paths are not permitted"

    raw_parts = raw_path.split("/")
    segments: list[str] = []
    for idx, part in enumerate(raw_parts):
        if part == "":
            return None, "Error: empty path segment is not permitted"
        # Prevents parent-directory traversal outside /workspace.
        if part == "..":
            return None, "Error: path traversal ('..') is not permitted"
        if part == ".":
            if idx == 0:
                continue
            return None, "Error: '.' segment is only permitted as leading './'"
        segments.append(part)

    if not segments:
        return None, "Error: path cannot refer to the workspace root directory"
    return segments, None


def _open_parent_dir_fd(
    root_fd: int, parent_segments: list[str], *, create_missing: bool
) -> int:
    """Walk parent directories from root_fd using O_NOFOLLOW on every hop."""
    cur_fd = root_fd
    try:
        for seg in parent_segments:
            if create_missing:
                try:
                    os.mkdir(seg, 0o755, dir_fd=cur_fd)
                except FileExistsError:
                    pass
            # Prevents symlinked parent directory traversal outside /workspace.
            next_fd = os.open(
                seg,
                os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                dir_fd=cur_fd,
            )
            if cur_fd != root_fd:
                os.close(cur_fd)
            cur_fd = next_fd
        return cur_fd
    except BaseException:
        if cur_fd != root_fd:
            os.close(cur_fd)
        raise


def _handle_read(rel_path: Any, max_bytes: int) -> dict[str, Any]:
    segments, err = _parse_relative_segments(rel_path)
    if err is not None or segments is None:
        return {"ok": False, "error": err or "Error: invalid path"}

    # Prevents negative or absurdly huge read budgets.
    capped_max = max(1, min(int(max_bytes), DEFAULT_MAX_WRITE_BYTES))
    root_fd = os.open(WORKSPACE_ROOT, os.O_RDONLY | os.O_DIRECTORY)
    parent_fd = root_fd
    file_fd: int | None = None
    try:
        parent_fd = _open_parent_dir_fd(root_fd, segments[:-1], create_missing=False)
        # Prevents symlink escape, TOCTOU swaps, and FIFO blocking on open().
        file_fd = os.open(
            segments[-1],
            os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
            dir_fd=parent_fd,
        )
        st = os.fstat(file_fd)
        # Prevents reading directories, FIFOs, sockets, or device nodes.
        if not stat.S_ISREG(st.st_mode):
            return {"ok": False, "error": f"Error: '{rel_path}' is not a regular file"}

        chunks: list[bytes] = []
        remaining = capped_max + 1
        while remaining > 0:
            chunk = os.read(file_fd, min(16_384, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)

        data = b"".join(chunks)
        if len(data) > capped_max:
            text = data[:capped_max].decode("utf-8", errors="replace")
            text += f"\n[TRUNCATED: file exceeded {capped_max} bytes]"
        else:
            text = data.decode("utf-8", errors="replace")
        return {"ok": True, "result": text}
    except OSError as exc:
        return {"ok": False, "error": _format_os_error(exc, str(rel_path))}
    finally:
        if file_fd is not None:
            os.close(file_fd)
        if parent_fd != root_fd:
            os.close(parent_fd)
        os.close(root_fd)


def _handle_write(rel_path: Any, content: Any, max_bytes: int) -> dict[str, Any]:
    segments, err = _parse_relative_segments(rel_path)
    if err is not None or segments is None:
        return {"ok": False, "error": err or "Error: invalid path"}
    if not isinstance(content, str):
        return {"ok": False, "error": "Error: write_file 'content' must be a string"}

    encoded = content.encode("utf-8")
    capped_max = max(1, min(int(max_bytes), 10 * 1024 * 1024))
    # Prevents disk/memory exhaustion from oversized write payloads.
    if len(encoded) > capped_max:
        return {
            "ok": False,
            "error": f"Error: content size ({len(encoded)} bytes) exceeds limit ({capped_max} bytes)",
        }

    root_fd = os.open(WORKSPACE_ROOT, os.O_RDONLY | os.O_DIRECTORY)
    parent_fd = root_fd
    file_fd: int | None = None
    try:
        parent_fd = _open_parent_dir_fd(root_fd, segments[:-1], create_missing=True)
        # Prevents symlink overwrite outside /workspace, TOCTOU races, and FIFO write-open hangs.
        file_fd = os.open(
            segments[-1],
            os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW | os.O_NONBLOCK,
            0o644,
            dir_fd=parent_fd,
        )
        st = os.fstat(file_fd)
        # Prevents writing to FIFOs, sockets, or special files.
        if not stat.S_ISREG(st.st_mode):
            return {"ok": False, "error": f"Error: '{rel_path}' is not a regular file"}

        view = memoryview(encoded)
        written = 0
        while written < len(encoded):
            n = os.write(file_fd, view[written:])
            if n <= 0:
                raise OSError("short write")
            written += n
        return {"ok": True, "result": f"Wrote {written} bytes to {rel_path}"}
    except OSError as exc:
        return {"ok": False, "error": _format_os_error(exc, str(rel_path))}
    finally:
        if file_fd is not None:
            os.close(file_fd)
        if parent_fd != root_fd:
            os.close(parent_fd)
        os.close(root_fd)


def _format_os_error(exc: OSError, rel_path: str) -> str:
    if exc.errno == errno.ELOOP:
        return f"Error: symlinks are not permitted in workspace path '{rel_path}'"
    if exc.errno == errno.ENOENT:
        return f"Error: file or directory not found: '{rel_path}'"
    if exc.errno in (errno.EISDIR, errno.ENOTDIR):
        return f"Error: invalid path target (directory mismatch): '{rel_path}'"
    if exc.errno == errno.ENXIO:
        return f"Error: '{rel_path}' is not a regular file (FIFO or special device)"
    if exc.errno == errno.EACCES:
        return f"Error: permission denied for '{rel_path}'"
    return f"Error: I/O failure on '{rel_path}': {exc.strerror or exc}"


def main() -> int:
    # Prevents unbounded stdin buffering inside the helper process.
    raw = sys.stdin.buffer.read(MAX_REQUEST_BYTES + 1)
    if len(raw) > MAX_REQUEST_BYTES:
        resp = {"ok": False, "error": "Error: I/O request payload exceeded size limit"}
        sys.stdout.write(json.dumps(resp))
        return 0

    try:
        req = json.loads(raw.decode("utf-8"))
    except Exception as exc:
        sys.stdout.write(json.dumps({"ok": False, "error": f"Error: malformed I/O request: {exc}"}))
        return 0

    if not isinstance(req, dict):
        sys.stdout.write(json.dumps({"ok": False, "error": "Error: I/O request must be a JSON object"}))
        return 0

    op = req.get("op")
    if op == "read":
        resp = _handle_read(req.get("path"), int(req.get("max_bytes", DEFAULT_MAX_READ_BYTES)))
    elif op == "write":
        resp = _handle_write(
            req.get("path"),
            req.get("content"),
            int(req.get("max_bytes", DEFAULT_MAX_WRITE_BYTES)),
        )
    else:
        resp = {"ok": False, "error": f"Error: unsupported I/O operation '{op}'"}

    sys.stdout.write(json.dumps(resp))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

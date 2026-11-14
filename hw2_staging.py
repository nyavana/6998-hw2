"""Stage approved source entries for the packaged target revisions."""

import errno
from hashlib import file_digest
import os
from pathlib import Path
import shutil
import stat
from tempfile import TemporaryDirectory


# /app/target-commit is installed by the image build from the pinned Git archive.
OWASP_COMMIT = "f1291485808b66e20ddb6b01b10dc71b3df8c8ba"
TARGETS = {
    OWASP_COMMIT: ("mcp.toml", ("testcode", "helpers", "app.py")),
    "eff8027f3dc4910be1659ee71f4b4a454ade5a8c": ("mcp-radicale.toml", ("radicale",)),
    "bbe9c7eeb520b0a67e92d133dfc137a3688dc7f2": (
        "mcp-sglang.toml",
        ("python/sglang/multimodal_gen/runtime", "scripts/playground/replay_request_dump.py"),
    ),
}


def _check_tree(path):
    info = path.lstat()
    if path.name == ".git" or path.match("expectedresults*.csv"):
        raise ValueError("withheld entry in staged source")
    if stat.S_ISDIR(info.st_mode):
        for child in path.iterdir():
            _check_tree(child)
    elif not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise ValueError("source entries must be directories or singly linked regular files")


def _check_entries(root, entries):
    for entry in entries:
        path = root / entry
        # A nested allowlisted entry may have intermediate directories outside the grant.
        for parent in Path(entry).parents:
            if parent != Path(".") and (root / parent).is_symlink():
                raise ValueError("source path contains a directory link")
        _check_tree(path)
        if path.is_file() != entry.endswith(".py"):
            raise ValueError(f"unexpected source type for {entry}")


def _check_prepared(workspace, entries):
    _check_entries(workspace, entries)
    # Only inspect container directories above the granted subtrees here.
    expected = {}
    for entry in entries:
        folder = workspace
        for part in Path(entry).parts:
            expected.setdefault(folder, set()).add(part)
            folder = folder / part
    for folder, names in expected.items():
        if {child.name for child in folder.iterdir()} != names:
            raise ValueError("prepared workspace contains entries outside the staging list")


def stage_approved_files(source, workspace, entries):
    if workspace.resolve() != workspace.absolute():
        raise ValueError("workspace path must not traverse links")
    workspace.parent.mkdir(parents=True, exist_ok=True)
    if workspace.exists() and any(workspace.iterdir()):
        _check_prepared(workspace, entries)
        return workspace

    _check_entries(source, entries)
    with TemporaryDirectory(dir=workspace.parent) as temp:
        staged = Path(temp) / "target"
        for entry in entries:
            original, copy = source / entry, staged / entry
            copy.parent.mkdir(parents=True, exist_ok=True)
            if original.is_dir():
                shutil.copytree(original, copy)
            else:
                shutil.copy2(original, copy)
        try:
            staged.rename(workspace)
        except OSError as error:
            # Another server can finish staging the same workspace first.
            if error.errno not in (errno.EEXIST, errno.ENOTEMPTY) or workspace.is_symlink():
                raise
            _check_prepared(workspace, entries)
    return workspace


def staged_source_manifest(root, baseline=None):
    """Fingerprint the prepared tree. On recheck, never open newly added entries."""
    manifest = {}
    directory_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW

    def visit(parent, name, path):
        if baseline is not None and path not in baseline:
            manifest[path] = "added"
            return
        try:
            info = os.stat(name, dir_fd=parent, follow_symlinks=False)
            if stat.S_ISDIR(info.st_mode):
                manifest[path] = "directory"
                if baseline is not None and baseline[path] != "directory":
                    return
                fd = os.open(name, directory_flags, dir_fd=parent)
                try:
                    for child in os.listdir(fd):
                        visit(fd, child, child if path == "." else f"{path}/{child}")
                finally:
                    os.close(fd)
            elif stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and path != ".":
                if baseline is not None and (baseline[path] == "directory" or baseline[path][0] != info.st_size):
                    manifest[path] = "replaced"
                    return
                fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
                with os.fdopen(fd, "rb") as source:
                    opened = os.fstat(fd)
                    if stat.S_ISREG(opened.st_mode) and opened.st_nlink == 1:
                        manifest[path] = (opened.st_size, file_digest(source, "sha256").digest())
                    else:
                        manifest[path] = "unsafe"
            else:
                manifest[path] = "unsafe"
        except OSError:
            if baseline is None:
                raise
            manifest[path] = "unreadable"
        if baseline is None and manifest[path] == "unsafe":
            raise ValueError(f"unexpected entry in prepared source: {path}")

    visit(None, root, ".")
    return manifest

"""Files that `is-agent-mine init` creates: is-agent-mine.json (settings) and .env (secret)."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

from .core import KeyRing, Policy

KEYS_VARIABLE = "IS_AGENT_MINE_KEYS"


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    if len(dict(pairs)) != len(pairs):
        raise ValueError(f"repeated name in {[name for name, _ in pairs]}")
    return dict(pairs)


def load_policy(path: str | os.PathLike[str] = "is-agent-mine.json") -> Policy:
    # Windows editors can add a byte order mark, which utf-8-sig ignores
    return Policy.from_dict(json.loads(Path(path).read_text(encoding="utf-8-sig"), object_pairs_hook=_unique))


def load_keys(env_file: str | os.PathLike[str] = ".env") -> KeyRing:
    """Read the master keys from the environment, or else from an env file."""
    text = os.environ.get(KEYS_VARIABLE, "")
    if not text and Path(env_file).is_file():
        lines = [line.partition("=") for line in Path(env_file).read_text(encoding="utf-8-sig").splitlines()]
        found = [value for name, _, value in lines if name.split() in ([KEYS_VARIABLE], ["export", KEYS_VARIABLE])]
        if len(found) > 1:
            raise ValueError(f"{env_file} has more than one {KEYS_VARIABLE} line. Put all keys in one, separated by commas")
        text = found[0].strip().strip("\"'") if found else ""
    if not text:
        raise ValueError(f"{KEYS_VARIABLE} is not set and {env_file} does not contain it")
    return KeyRing.parse(text)


def _restrict(path: str | os.PathLike[str]) -> None:
    """Windows ignores the file mode, so replace the permissions of the folder."""
    # Full paths, so that a program in the current folder cannot run instead
    system = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32")
    try:
        user = subprocess.run([os.path.join(system, "whoami.exe"), "/user", "/fo", "csv", "/nh"],
                              check=True, capture_output=True).stdout.decode("ascii", "replace")
        sid = user.strip().rpartition(",")[2].strip('"')
        subprocess.run([os.path.join(system, "icacls.exe"), os.fspath(path), "/inheritance:r", "/grant:r", f"*{sid}:F"],
                       check=True, capture_output=True)
    except (OSError, subprocess.SubprocessError):
        print(f"Warning: other accounts on this computer may be able to read {path}. "
              "Check the permissions of the file", file=sys.stderr)


def write_new(path: str | os.PathLike[str], text: str, *, secret: bool = True) -> None:
    """Create a new file and never overwrite one. If writing fails, remove it.

    Only the owner can read the file. On Windows this is done for secret files
    only, and a warning is printed if it is not possible.
    """
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
            if secret and os.name == "nt":
                _restrict(path)  # before the secret is in the file
            f.write(text)
    except BaseException:
        os.unlink(path)
        raise

#!/usr/bin/env python3
"""Stop passwords and API keys from being committed to git."""
import argparse
import os
import re
import stat
import subprocess
import sys

PATTERNS = {
    "AWS access key": r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b",
    "GitHub token": r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{50,})",
    "Private key": r"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----",
    "Slack token": r"\bxox[abprs]-[A-Za-z0-9-]{10,}",
    "Google API key": r"\bAIza[0-9A-Za-z_-]{35}",
    "Stripe live key": r"\b[sr]k_live_[0-9A-Za-z]{20,}",
    "Hard-coded secret": r"(?i)(?:password|passwd|secret|api_?key|token)\w*[\"']?\s*[:=]\s*[\"'][^\"'\s]{8,}[\"']",
}
ALLOW = "secret-guard: allow"


def scan_text(text):
    """Return (line number, kind) pairs. The secret itself is never returned."""
    hits = []
    for number, line in enumerate(text.splitlines(), 1):
        if ALLOW in line:
            continue
        for kind, pattern in PATTERNS.items():
            if re.search(pattern, line):
                hits.append((number, kind))
                break
    return hits


def git(*args):
    return subprocess.run(["git", *args], capture_output=True, check=True).stdout


def staged_files():
    out = git("diff", "--cached", "--name-only", "--diff-filter=ACMR", "-z")
    for name in out.decode("utf-8", "surrogateescape").split("\0"):
        if name:
            # Read what is staged, not what is on disk.
            yield name, git("show", f":{name}")


def disk_files(paths):
    for path in paths:
        if os.path.isdir(path):
            for root, dirs, files in os.walk(path):
                dirs[:] = [d for d in dirs if d not in (".git", "node_modules", ".venv")]
                yield from disk_files(os.path.join(root, f) for f in files)
        else:
            with open(path, "rb") as f:
                yield path, f.read()


def install():
    hook = git("rev-parse", "--git-path", "hooks/pre-commit").decode().strip()
    if os.path.exists(hook):
        sys.exit(f"{hook} already exists. Add the scan command to it yourself.")
    os.makedirs(os.path.dirname(hook) or ".", exist_ok=True)
    python = sys.executable.replace("\\", "/")
    script = os.path.abspath(__file__).replace("\\", "/")
    with open(hook, "w", newline="\n") as f:
        f.write(f'#!/bin/sh\nexec "{python}" "{script}" --staged\n')
    os.chmod(hook, os.stat(hook).st_mode | stat.S_IEXEC)
    print(f"Installed {hook}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("paths", nargs="*", help="files or folders to scan")
    parser.add_argument("--staged", action="store_true", help="scan what is about to be committed")
    parser.add_argument("--install", action="store_true", help="add a pre-commit hook to this repo")
    args = parser.parse_args()
    if args.install:
        return install()
    if not args.staged and not args.paths:
        parser.error("give paths, --staged or --install")
    for path in args.paths:
        if not os.path.exists(path):
            parser.error(f"not found: {path}")
    found = 0
    for name, data in staged_files() if args.staged else disk_files(args.paths):
        if b"\0" in data[:8000]:
            continue
        for line, kind in scan_text(data.decode("utf-8", "replace")):
            print(f"{name}:{line}: possible {kind}")
            found += 1
    if found:
        print(f"\n{found} possible secret(s). Remove them, or add '{ALLOW}' to a false alarm.")
        sys.exit(1)


if __name__ == "__main__":
    main()

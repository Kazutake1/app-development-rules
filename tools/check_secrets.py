#!/usr/bin/env python3
"""Offline, value-redacted credential gate. Python 3.10+, no dependencies."""
import argparse
import base64
import json
import os
from pathlib import Path
import re
import subprocess
import sys

# These patterns are also assembled in tests; never include real credentials.
PATTERNS = {
    "google_web_key": rb"AIza[A-Za-z0-9_-]{35}",
    "private_key": rb"-----BEGIN (?:RSA |EC |OPENSSH |ENCRYPTED |DSA )?PRIVATE KEY-----",
    "github_token": rb"(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,})",
    "openai_key": rb"sk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{32,}",
    "supabase_secret": rb"sb_secret_[A-Za-z0-9_-]{20,}",
    "aws_access_key": rb"(?:AKIA|ASIA)[A-Z0-9]{16}",
    "google_oauth_token": rb"ya29\.[A-Za-z0-9_-]{30,}",
    "slack_token": rb"xox[baprs]-[A-Za-z0-9-]{15,}",
    "credential_url": rb"(?i)(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?)://[^\s/:@]+:[^\s/@]+@",
}
JWT = re.compile(rb"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")
SENSITIVE_FILENAME = re.compile(r"(?:^|/)(?:\.env(?:\..*)?|.*\.(?:pem|p12|pfx|key|sqlite3?|db)|(?:service[-_]?account|credentials)[^/]*\.json)$", re.I)
MAX_BYTES = 64 * 1024 * 1024

def found(path, data):
    flags = set()
    if SENSITIVE_FILENAME.search(path):
        flags.add("sensitive_filename")
    for category, pattern in PATTERNS.items():
        for match in re.finditer(pattern, data):
            # Only generated vendor OCR wasm wrappers, and only matches fully
            # embedded in a long encoded run; never exempt ordinary source.
            if re.fullmatch(r"vendor/ocr/tesseract-core(?:-[a-z0-9-]+)?\.wasm\.js", path):
                left = data[max(0, match.start()-128):match.start()]
                right = data[match.end():match.end()+128]
                if (category in {"google_web_key", "aws_access_key"} and
                        re.fullmatch(rb"[A-Za-z0-9+/=_-]{128}", left) and
                        re.fullmatch(rb"[A-Za-z0-9+/=_-]{128}", right)):
                    continue
            flags.add(category)
    for match in JWT.finditer(data):
        # A legacy browser anon key is a public identifier, not an admin token.
        # Any non-anon/unparseable JWT-shaped value is blocked.
        try:
            payload = match.group().split(b".")[1]
            claims = json.loads(base64.urlsafe_b64decode(payload + b"=" * (-len(payload) % 4)))
            if not isinstance(claims, dict) or claims.get("role") != "anon":
                flags.add("jwt_token")
        except (ValueError, TypeError):
            flags.add("jwt_token")
    # No arbitrary binary backup/archives in staged changes or distribution.
    if re.search(r"(?:^|/)[^/]*(?:backup|バックアップ)[^/]*\.(?:json|zip|gz|db|sqlite|sqlite3)$", path, re.I) and not path.startswith(("tests/", "test/")):
        flags.add("backup_candidate")
    return flags

def git(repo, *args):
    return subprocess.check_output(["git", "-C", str(repo), *args], stderr=subprocess.DEVNULL)
def git_files(repo, staged, tree):
    if staged:
        # Read actual index bytes, not the working-tree version.
        records = git(repo, "ls-files", "--stage", "-z").split(b"\0")
        for rec in filter(None, records):
            fields, raw = rec.split(b"\t", 1)
            mode, oid, stage = fields.split()
            if stage != b"0":
                raise ValueError("unmerged index")
            if mode not in (b"100644", b"100755"):
                raise ValueError("unreviewed nonregular file")
            yield os.fsdecode(raw), git(repo, "cat-file", "blob", oid.decode("ascii"))
    else:
        for rec in filter(None, git(repo, "ls-tree", "-r", "-z", tree).split(b"\0")):
            fields, raw = rec.split(b"\t", 1)
            mode, kind, oid = fields.split()
            if kind != b"blob" or mode not in (b"100644", b"100755"):
                raise ValueError("unreviewed non-blob entry")
            yield os.fsdecode(raw), git(repo, "cat-file", "blob", oid.decode("ascii"))
def range_files(repo, revision_range):
    commits = git(repo, "rev-list", revision_range, "--").splitlines()
    if not commits:
        raise ValueError("empty commit range")
    for oid in commits:
        yield from git_files(repo, False, oid.decode("ascii"))

def directory_files(root):
    for path in sorted(root.rglob("*")):
        if path.is_symlink():
            raise ValueError("unreviewed symbolic link")
        if path.is_file():
            if path.stat().st_size > MAX_BYTES:
                raise ValueError("oversized unreviewed file")
            yield path.relative_to(root).as_posix(), path.read_bytes()
def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument("--staged", action="store_true")
    modes.add_argument("--tree")
    modes.add_argument("--range", dest="revision_range")
    modes.add_argument("--artifact", type=Path)
    parser.add_argument("--repo", type=Path, default=Path.cwd())
    args = parser.parse_args()
    try:
        if args.artifact:
            entries = directory_files(args.artifact)
        elif args.revision_range:
            entries = range_files(args.repo, args.revision_range)
        else:
            entries = git_files(args.repo, args.staged, args.tree)
        checked = 0
        blocking = 0
        for path, data in entries:
            if len(data) > MAX_BYTES:
                raise ValueError("oversized unreviewed file")
            checked += 1
            flags = found(path, data)
            if flags:
                blocking += 1
                # File name can itself contain a secret. Report only ordinal and categories.
                print(f"BLOCK file #{checked}: {', '.join(sorted(flags))}")
        if not checked:
            raise ValueError("empty scan")
        print(f"checked={checked}; blocked={blocking}")
        return 1 if blocking else 0
    except (OSError, ValueError, subprocess.CalledProcessError):
        # Avoid raw exception messages which may contain credentials or paths.
        print("BLOCK: scan could not be completed")
        return 2
if __name__ == "__main__":
    sys.exit(main())

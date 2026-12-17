import fnmatch
import hashlib
import os
from pathlib import Path
from typing import Dict, List, Optional


def sha256_file(file_path: Path, chunk_size: int = 65536) -> Optional[str]:
    digest = hashlib.sha256()
    try:
        with file_path.open("rb") as handle:
            while True:
                chunk = handle.read(chunk_size)
                if not chunk:
                    break
                digest.update(chunk)
        return digest.hexdigest()
    except (OSError, PermissionError):
        return None


def is_ignored(target_path: str, patterns: List[str]) -> bool:
    normalized = target_path.replace("\\", "/")
    name = os.path.basename(normalized)
    for pattern in patterns:
        pat = pattern.replace("\\", "/")
        if fnmatch.fnmatch(normalized, pat) or fnmatch.fnmatch(name, pat):
            return True
    return False


def collect_snapshot(
    watch_paths: List[str],
    ignore_patterns: List[str],
    follow_symlinks: bool = False,
    chunk_size: int = 65536,
) -> Dict[str, dict]:
    records: Dict[str, dict] = {}

    for raw_root in watch_paths:
        root = Path(raw_root).resolve()
        if not root.exists():
            continue

        for current_root, dirnames, filenames in os.walk(root, followlinks=follow_symlinks):
            current_path = Path(current_root)

            dirnames[:] = [
                d for d in dirnames
                if not is_ignored(str((current_path / d).resolve()), ignore_patterns)
            ]

            for filename in filenames:
                raw_entry = current_path / filename
                resolved_path = raw_entry.resolve()
                if is_ignored(str(resolved_path), ignore_patterns):
                    continue

                try:
                    stat_result = os.stat(resolved_path) if follow_symlinks else os.lstat(raw_entry)
                except (OSError, PermissionError):
                    continue

                if not follow_symlinks and raw_entry.is_symlink():
                    file_hash = "SYMLINK"
                else:
                    file_hash = sha256_file(resolved_path, chunk_size=chunk_size)
                    if file_hash is None:
                        continue

                key = str(resolved_path)
                records[key] = {
                    "path": key,
                    "sha256": file_hash,
                    "mode": oct(stat_result.st_mode & 0o777),
                    "size": stat_result.st_size,
                    "mtime": stat_result.st_mtime,
                }

    return records

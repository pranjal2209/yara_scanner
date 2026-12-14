#!/usr/bin/env python3
"""Production-grade YARA scanner for single files and directories."""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass, field
import json
import logging
import os
from pathlib import Path
import sys
from typing import Any

import yara

RULE_EXTENSIONS = {".yar", ".yara"}


@dataclass
class StringHit:
    identifier: str
    offset: int
    data_hex: str
    data_preview: str


@dataclass
class RuleMatchRecord:
    rule: str
    namespace: str
    tags: list[str]
    meta: dict[str, Any]
    strings: list[StringHit] = field(default_factory=list)


@dataclass
class ScanFileResult:
    path: str
    status: str  # "matched" | "clean" | "skipped" | "error" | "timeout"
    matches: list[RuleMatchRecord] = field(default_factory=list)
    error: str | None = None


class YaraScanner:
    """Compiles YARA signatures and scans files or directory trees."""

    def __init__(
        self,
        rules: yara.Rules,
        *,
        timeout: int = 30,
        fast: bool = False,
        max_file_size_bytes: int | None = 100 * 1024 * 1024,  # 100 MB default
        follow_symlinks: bool = False,
        workers: int = 4,
    ) -> None:
        self.rules = rules
        self.timeout = timeout
        self.fast = fast
        self.max_file_size_bytes = max_file_size_bytes
        self.follow_symlinks = follow_symlinks
        self.workers = max(1, workers)
        self.logger = logging.getLogger(self.__class__.__name__)

    @classmethod
    def from_path(
        cls,
        rule_path: str | Path,
        *,
        recursive: bool = True,
        strict_rules: bool = False,
        timeout: int = 30,
        fast: bool = False,
        max_file_size_bytes: int | None = 100 * 1024 * 1024,
        follow_symlinks: bool = False,
        workers: int = 4,
    ) -> YaraScanner:
        """Load rules from a single file or a directory of .yar/.yara files."""
        logger = logging.getLogger(cls.__name__)
        path = Path(rule_path)
        if not path.exists():
            raise FileNotFoundError(f"Rule path does not exist: {path}")

        rule_files = cls._discover_rule_files(path, recursive=recursive)
        if not rule_files:
            raise ValueError(f"No YARA rule files ({RULE_EXTENSIONS}) found at: {path}")

        compiled_rules = cls._compile_rule_files(
            rule_files,
            strict_rules=strict_rules,
            logger=logger,
        )
        return cls(
            compiled_rules,
            timeout=timeout,
            fast=fast,
            max_file_size_bytes=max_file_size_bytes,
            follow_symlinks=follow_symlinks,
            workers=workers,
        )

    @staticmethod
    def _discover_rule_files(rule_path: Path, *, recursive: bool) -> list[Path]:
        if rule_path.is_file():
            return [rule_path]
        if not rule_path.is_dir():
            raise ValueError(f"Unsupported rule path type: {rule_path}")

        iterator = rule_path.rglob("*") if recursive else rule_path.glob("*")
        files = [
            p.resolve()
            for p in iterator
            if p.is_file() and p.suffix.lower() in RULE_EXTENSIONS
        ]
        return sorted(files)

    @staticmethod
    def _compile_rule_files(
        rule_files: list[Path],
        *,
        strict_rules: bool,
        logger: logging.Logger,
    ) -> yara.Rules:
        """Compile multiple rule files using unique namespaces per file."""
        filepaths_map: dict[str, str] = {}
        for idx, file_path in enumerate(rule_files):
            # Unique namespace prevents collisions when two files define the same rule name
            namespace = f"ns_{idx}_{file_path.stem}"
            filepaths_map[namespace] = str(file_path)

        try:
            rules = yara.compile(
                filepaths=filepaths_map,
                error_on_warning=strict_rules,
            )
            for warning in getattr(rules, "warnings", []) or []:
                logger.warning("YARA compiler warning: %s", warning)
            return rules
        except yara.Error as exc:
            if strict_rules or len(filepaths_map) == 1:
                raise RuntimeError(f"Failed to compile YARA rules: {exc}") from exc

            # Resilient fallback: skip broken rule files in directory mode
            logger.warning(
                "Batch rule compilation failed (%s); falling back to per-file loading.",
                exc,
            )
            valid_map: dict[str, str] = {}
            for ns, fpath in filepaths_map.items():
                try:
                    yara.compile(filepath=fpath, error_on_warning=strict_rules)
                    valid_map[ns] = fpath
                except yara.Error as file_exc:
                    logger.error("Skipping invalid rule file '%s': %s", fpath, file_exc)

            if not valid_map:
                raise RuntimeError("No valid YARA rule files remained after filtering.") from exc

            return yara.compile(filepaths=valid_map, error_on_warning=strict_rules)

    @staticmethod
    def _format_match(match: yara.Match) -> RuleMatchRecord:
        hits: list[StringHit] = []
        for string_match in match.strings:
            for instance in string_match.instances:
                raw: bytes = instance.matched_data
                preview = raw.decode("utf-8", errors="replace")
                preview = "".join(ch if ch.isprintable() else "." for ch in preview)[:80]
                hits.append(
                    StringHit(
                        identifier=string_match.identifier,
                        offset=instance.offset,
                        data_hex=raw.hex(),
                        data_preview=preview,
                    )
                )
        return RuleMatchRecord(
            rule=match.rule,
            namespace=match.namespace,
            tags=list(match.tags),
            meta=dict(match.meta),
            strings=hits,
        )

    def scan_file(self, target_path: str | Path) -> ScanFileResult:
        """Scan a single file safely."""
        path = Path(target_path)
        try:
            if path.is_symlink() and not self.follow_symlinks:
                return ScanFileResult(
                    path=str(path),
                    status="skipped",
                    error="Symlink skipped (follow_symlinks=False)",
                )

            if not path.exists() or not path.is_file():
                return ScanFileResult(
                    path=str(path),
                    status="skipped",
                    error="Not a regular accessible file",
                )

            if self.max_file_size_bytes is not None:
                size = path.stat().st_size
                if size > self.max_file_size_bytes:
                    return ScanFileResult(
                        path=str(path),
                        status="skipped",
                        error=f"File size ({size} bytes) exceeds limit ({self.max_file_size_bytes} bytes)",
                    )

            raw_matches = self.rules.match(
                filepath=str(path),
                timeout=self.timeout,
                fast=self.fast,
            )
            formatted = [self._format_match(m) for m in raw_matches]
            status = "matched" if formatted else "clean"
            return ScanFileResult(path=str(path), status=status, matches=formatted)

        except yara.TimeoutError:
            return ScanFileResult(
                path=str(path),
                status="timeout",
                error=f"Scan timed out after {self.timeout}s",
            )
        except (OSError, yara.Error) as exc:
            return ScanFileResult(
                path=str(path),
                status="error",
                error=str(exc),
            )

    def _discover_target_files(self, target_path: Path, *, recursive: bool) -> list[Path]:
        if target_path.is_file():
            return [target_path]
        if not target_path.is_dir():
            raise ValueError(f"Unsupported target path: {target_path}")

        files: list[Path] = []
        if recursive:
            for root, dirnames, filenames in os.walk(
                target_path,
                followlinks=self.follow_symlinks,
            ):
                if not self.follow_symlinks:
                    dirnames[:] = [d for d in dirnames if not (Path(root) / d).is_symlink()]
                for name in filenames:
                    files.append(Path(root) / name)
        else:
            for entry in target_path.iterdir():
                if entry.is_file() or (entry.is_symlink() and self.follow_symlinks):
                    files.append(entry)
        return files

    def scan_target(
        self,
        target_path: str | Path,
        *,
        recursive: bool = True,
    ) -> list[ScanFileResult]:
        """Scan a single file or an entire directory using a worker pool."""
        path = Path(target_path)
        if not path.exists():
            raise FileNotFoundError(f"Target path does not exist: {path}")

        files = self._discover_target_files(path, recursive=recursive)
        if not files:
            return []

        if len(files) == 1 or self.workers == 1:
            return [self.scan_file(f) for f in files]

        results: list[ScanFileResult] = []
        with ThreadPoolExecutor(max_workers=self.workers) as executor:
            future_to_file = {executor.submit(self.scan_file, f): f for f in files}
            for future in as_completed(future_to_file):
                results.append(future.result())

        results.sort(key=lambda r: r.path)
        return results


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Production YARA scanner for single files and directories."
    )
    parser.add_argument(
        "-r",
        "--rules",
        required=True,
        help="Path to a .yar/.yara rule file or a directory of rule files.",
    )
    parser.add_argument(
        "-t",
        "--target",
        required=True,
        help="Path to a file or directory to scan.",
    )
    parser.add_argument(
        "--no-recursive-rules",
        action="store_true",
        help="Do not search subdirectories when loading rules from a directory.",
    )
    parser.add_argument(
        "--no-recursive-target",
        action="store_true",
        help="Do not search subdirectories when scanning a target directory.",
    )
    parser.add_argument(
        "--strict-rules",
        action="store_true",
        help="Treat YARA compiler warnings as errors and fail on any invalid rule file.",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=30,
        help="Per-file scan timeout in seconds (default: 30).",
    )
    parser.add_argument(
        "--fast",
        action="store_true",
        help="Enable YARA fast matching mode.",
    )
    parser.add_argument(
        "--max-size-mb",
        type=float,
        default=100.0,
        help="Skip files larger than this size in MB; set to 0 for unlimited (default: 100).",
    )
    parser.add_argument(
        "--follow-symlinks",
        action="store_true",
        help="Follow symlinks during rule discovery and target scanning.",
    )
    parser.add_argument(
        "--workers",
        type=int,
        default=4,
        help="Number of worker threads for directory scans (default: 4).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Output results as JSON.",
    )
    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="Enable debug logging.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )

    max_bytes = None if args.max_size_mb <= 0 else int(args.max_size_mb * 1024 * 1024)

    try:
        scanner = YaraScanner.from_path(
            args.rules,
            recursive=not args.no_recursive_rules,
            strict_rules=args.strict_rules,
            timeout=args.timeout,
            fast=args.fast,
            max_file_size_bytes=max_bytes,
            follow_symlinks=args.follow_symlinks,
            workers=args.workers,
        )
        results = scanner.scan_target(
            args.target,
            recursive=not args.no_recursive_target,
        )
    except Exception as exc:
        logging.getLogger("main").error("Scanner initialization or scan failed: %s", exc)
        return 2

    matched_files = [r for r in results if r.status == "matched"]
    errored_files = [r for r in results if r.status in {"error", "timeout"}]

    if args.json:
        payload = {
            "summary": {
                "total_scanned": len(results),
                "matched": len(matched_files),
                "clean": sum(1 for r in results if r.status == "clean"),
                "skipped": sum(1 for r in results if r.status == "skipped"),
                "errors_or_timeouts": len(errored_files),
            },
            "results": [asdict(r) for r in results],
        }
        print(json.dumps(payload, indent=2))
    else:
        for item in matched_files:
            print(f"[MATCH] {item.path}")
            for m in item.matches:
                tags_str = f" [{', '.join(m.tags)}]" if m.tags else ""
                print(f"  - Rule: {m.rule} (ns: {m.namespace}){tags_str}")
                if m.meta:
                    print(f"    Meta: {m.meta}")
                for hit in m.strings:
                    print(
                        f"    Hit {hit.identifier} @ 0x{hit.offset:x}: "
                        f"preview={hit.data_preview!r} hex={hit.data_hex}"
                    )
        for item in errored_files:
            print(f"[{item.status.upper()}] {item.path}: {item.error}", file=sys.stderr)

        print(
            f"\nSummary: {len(results)} inspected | "
            f"{len(matched_files)} matched | "
            f"{sum(1 for r in results if r.status == 'clean')} clean | "
            f"{sum(1 for r in results if r.status == 'skipped')} skipped | "
            f"{len(errored_files)} errors/timeouts"
        )

    if matched_files:
        return 1
    if errored_files:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
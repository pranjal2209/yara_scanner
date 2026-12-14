# YARA Scanner

A command-line tool that loads YARA rules and scans a file or directory. It supports
recursive rule and target discovery, parallel directory scans, configurable file-size
limits, and human-readable or JSON output.

## Requirements

- Python 3
- Dependencies listed in [`requirements.txt`](requirements.txt)

## Setup

Create and activate a virtual environment, then install the dependencies:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

On Windows, activate the environment with:

```powershell
.venv\Scripts\Activate.ps1
```

## Usage

Scan a directory using the rules in `yara_rules/`:

```bash
python yara_scanner.py --rules yara_rules --target samples
```

Scan a single file with one rule file:

```bash
python yara_scanner.py --rules yara_rules/agentTesla.yara --target samples/agent_tesla.txt
```

Write results as JSON:

```bash
python yara_scanner.py --rules yara_rules --target samples --json
```

Use `--help` to see all available options:

```bash
python yara_scanner.py --help
```

## Options

| Option | Description |
| --- | --- |
| `-r`, `--rules` | Required. A `.yar`/`.yara` file or directory of rule files. |
| `-t`, `--target` | Required. A file or directory to scan. |
| `--no-recursive-rules` | Only look for rule files directly inside the rules directory. |
| `--no-recursive-target` | Scan only the files directly inside the target directory. |
| `--strict-rules` | Treat compiler warnings as errors and fail if any rule file is invalid. |
| `--timeout SECONDS` | Per-file scan timeout. Default: `30`. |
| `--fast` | Enable YARA fast matching mode. |
| `--max-size-mb MB` | Skip files larger than this size. Default: `100`; use `0` for no size limit. |
| `--follow-symlinks` | Follow symlinks during rule discovery and target scanning. |
| `--workers COUNT` | Worker threads for directory scans. Default: `4`. |
| `--json` | Emit a JSON summary and per-file results. |
| `-v`, `--verbose` | Enable debug logging. |

When loading a directory of rules, files with `.yar` and `.yara` extensions are
considered. In non-strict mode, invalid files may be skipped if other rule files can
be compiled.

## Output and exit codes

Human-readable output lists matched files and their rule hits. JSON output contains a
summary and results for each scanned file, including skipped files and scan errors.

- `0`: Scan completed without matches or scan errors.
- `1`: One or more files matched a rule.
- `2`: Initialization failed, or one or more files had scan errors or timed out.

## Project layout

```text
yara_scanner.py   Scanner implementation and command-line interface
requirements.txt  Python dependencies
yara_rules/       YARA rule files
samples/          Sample files for testing scans
```

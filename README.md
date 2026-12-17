# AegisAM

AegisAM is an explainable, user-mode anti-malware laboratory prototype for Windows. It follows the architecture in **MaoWei-Anti_Malware_Software.docx**: layered file triage, independent detection engines, documented risk scoring, reversible quarantine, signed rule updates, local history, and a responsive PySide6 desktop interface.

It is a defensive education project. It does not install a kernel driver, intercept every operating-system event, unpack arbitrary archives, or replace a commercial endpoint protection product.

## Features

- Quick, custom file, and recursive directory scans.
- Streaming SHA-256 checks against local trusted and known-bad sets.
- Compiled YARA rules with scan timeouts.
- PE header, section, import, signature-directory, and entropy heuristics.
- Explainable risk score: **35Y + 25P + 15E + 25B**, capped at 100.
- SQLite scan history and evidence records.
- Time-of-check/time-of-use hash verification before quarantine.
- Reversible quarantine with random storage names and integrity checks.
- Signed Ed25519 rule bundles, SHA-256 file manifests, anti-rollback checks, atomic activation, and rollback to the last good rules.
- Watchdog-based real-time monitoring with debounce, queue limits, and stable-file checks.
- CLI and PySide6 GUI.

## Requirements

- Windows 10 or newer.
- Python 3.12.
- The dependencies in **requirements.txt**.

The scanner can still run when an optional analysis library is unavailable. The result records that engine as unavailable instead of silently treating the file as clean.

## Installation

~~~powershell
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -e ".[dev]"
~~~

Initialize the local data directory:

~~~powershell
aegisam init
~~~

By default, AegisAM stores its database, quarantine, configuration, and active rules under the current user's application-data directory. Set **AEGISAM_HOME** or pass **--home PATH** to use an isolated location.

## Use

Launch the desktop interface:

~~~powershell
aegisam gui
~~~

Scan a file or directory:

~~~powershell
aegisam scan C:\path\to\target
aegisam scan --quick
aegisam scan --full
aegisam scan C:\samples --json --report reports\scan.json
~~~

Quarantine high-risk results only when explicitly requested:

~~~powershell
aegisam scan C:\samples --quarantine
aegisam quarantine list
aegisam quarantine restore ITEM_ID
aegisam quarantine restore ITEM_ID --to C:\recovered\sample.bin
aegisam quarantine delete ITEM_ID --yes-really-delete
~~~

Monitor one or more directories:

~~~powershell
aegisam monitor C:\Users\me\Downloads
~~~

The GUI supports custom, quick, and full scans, plus cooperative pause, resume, and cancellation between files. The monitor is intentionally user-mode and event-driven. Queue overflow is reported so a catch-up directory scan can be scheduled.

## Detection model

The pipeline validates the target, rejects symbolic-link aliases, checks file size, calculates SHA-256, applies local hash sets, runs YARA, parses PE files, samples entropy, normalizes evidence, and records the result.

| Score | Classification | Default response |
| ---: | --- | --- |
| 0-29 | Clean or low concern | Allow and record |
| 30-59 | Suspicious | Review; no automatic quarantine |
| 60-79 | Probable malicious | Recommend quarantine |
| 80-100 | Malicious | Quarantine only under explicit policy |

A known-bad SHA-256 is a deterministic score of 100. If an engine fails or is unavailable, a low score becomes `incomplete` instead of `clean`. Higher risk classifications remain visible alongside the errors. An unreadable target is `error`. The dashboard and scan badges show YARA readiness and issues seen during the current or most recent scan; hover for details. Historical results are not rescored.

The scan CLI returns 2 for probable or confirmed malware, otherwise 1 for file or engine failures, otherwise 0. YARA reads nonempty targets through read-only memory maps, including Unicode paths. This avoids a full Python byte copy, not the operating system's page cache. Use standalone UTF-8 rules for Unicode rule paths (includes are disabled there).

Hash files are stored in the data directory:

- **known_bad_sha256.txt**
- **trusted_sha256.txt**

Use one lowercase SHA-256 value per line. Text after **#** is treated as a comment.

## Signed rule updates

Generate a development key pair:

~~~powershell
python tools\generate_update_keys.py .keys
~~~

Keep the private key offline. Build a bundle:

~~~powershell
python tools\build_rule_bundle.py rules dist\rules-1.0.0.zip --version 1.0.0 --private-key .keys\rule-update-private.pem
~~~

Verify and install it:

~~~powershell
aegisam rules verify dist\rules-1.0.0.zip --public-key .keys\rule-update-public.pem
aegisam rules install dist\rules-1.0.0.zip --public-key .keys\rule-update-public.pem
~~~

The ZIP contains **manifest.json**, **manifest.sig**, and files below **rules/**. A failed signature, unsafe path, hash mismatch, replayed version, interrupted activation, or bundle without YARA rules is rejected.

## Project layout

~~~text
src/aegisam/
  config.py          local paths, limits, and initial rules
  models.py          scan and evidence data models
  pipeline.py        deterministic triage pipeline
  scoring.py         documented weighted risk score
  scanner.py         recursive and quick-scan orchestration
  storage.py         SQLite history and quarantine metadata
  quarantine.py      isolation, restore, integrity, and deletion
  updates.py         signed rule verification and atomic activation
  monitor.py         real-time file event handling
  engines/           YARA, PE, and entropy engines
  gui/               PySide6 desktop application
  cli.py             command-line interface
tests/               unit and integration tests
tools/               update key and signed-bundle utilities
rules/               development YARA rules
~~~

## Development

~~~powershell
python -m compileall -q src
pytest
ruff check src tests tools
mypy src/aegisam
bandit -c pyproject.toml -r src/aegisam
~~~

The GitHub Actions workflow runs these checks on Windows with Python 3.12.

## Safety notes

- Test detection with the harmless EICAR test file, not live malware.
- Do not place real samples in synchronized or shared folders.
- The default rules are demonstrations and require a benign regression corpus before production use.
- Quarantine is reversible. Permanent deletion always requires a separate explicit confirmation.
- A file can change between a scan and an action; AegisAM recalculates SHA-256 immediately before isolation.
- Real-time monitoring does not provide kernel-level blocking.
- Authenticode presence is only a weak signal; this prototype does not validate the full certificate chain.

See **SECURITY.md** for vulnerability reporting and operational limitations.


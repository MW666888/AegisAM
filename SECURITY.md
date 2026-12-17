# Security policy

## Supported status

AegisAM is a laboratory prototype. There is currently no production-supported release or security SLA.

## Reporting a vulnerability

Do not publish a working exploit, private key, or malicious sample in an issue. Report the affected component, version, reproduction steps using harmless fixtures, expected impact, and a proposed mitigation through a private repository security advisory.

## Trust boundaries

- Files and YARA rules are untrusted input.
- The GUI does not parse files directly.
- Scanner permissions are limited to the current user unless the operator explicitly elevates the process.
- Rule transport is not an authorization mechanism. Only a valid Ed25519 signature from the configured public key authorizes a bundle.
- The quarantine directory must not be shared, synchronized, or used as a scan target.

## Known limitations

- No kernel minifilter or pre-execution blocking.
- No archive recursion, emulation, sandbox detonation, cloud reputation, or complete Authenticode chain validation.
- Python parser isolation is limited by the current prototype implementation; deploy risky parsers in dedicated restricted worker processes before production use.
- Local administrators can modify the database and application data directory.


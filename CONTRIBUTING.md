# Contributing to Exposcope

Contributions are welcome.

## Before contributing

1. Read the project README.
2. Understand the architecture and module responsibilities.
3. Check existing issues before starting new work.
4. Discuss substantial changes before implementing them.

## Detector contributions

A detector contribution should include:

- A clear detection purpose.
- A description of the matching logic.
- Positive test cases.
- Negative test cases.
- False-positive considerations.
- Severity and confidence rationale.
- Remediation guidance.

Register a new detector in `scanner/detectors/__init__.py`. Nothing under
`scanner/core/` needs to change.

## Extractor contributions

An extractor contribution should include:

- Supported input formats.
- Normalized output expectations.
- Source metadata preservation.
- Error handling and resource limits.
- Tests using safe sample files.

## Security and privacy

Never submit real credentials, private keys, production tokens,
or unauthorized target data.

## Pull requests

Keep changes focused, documented, and covered by tests.

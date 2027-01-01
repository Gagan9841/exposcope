# Exposcope Architecture

## Architectural principle

Extractors retrieve and normalize content.
Detectors inspect normalized content.
The core engine coordinates both.
Reporters serialize and present findings.

## Processing flow

Input target -> Extractor -> Normalized content
-> Core engine -> Applicable detectors
-> Findings -> Reporter

## Separation of responsibilities

### Core
Owns scanning orchestration, shared models,
detector coordination, and reporting.

### Interfaces
Defines contracts for detectors and extractors.

### Extractors
Obtains content from web assets and application packages.

### Detectors
Inspects normalized content for potential security issues.

### Rules
Stores configurable detection definitions.

### Tests
Validates expected detections and prevents regressions.

## Design expectations

- Keep modules independently testable.
- Avoid coupling detectors to specific file formats.
- Preserve source metadata throughout processing.
- Redact sensitive evidence by default.
- Apply safe resource limits to untrusted inputs.

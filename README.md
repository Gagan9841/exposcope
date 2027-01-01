# Exposcope

**Application Exposure Intelligence Scanner**

Discover, analyze, and understand sensitive information
and security exposures in web and mobile application artifacts.

## Project Status

Early development. Interfaces and features may change.

## Intended Capabilities

- Secret and credential detection
- API and endpoint discovery
- Application exposure analysis
- Android and Flutter artifact inspection
- Structured security reporting

## Usage

```bash
pip install -e ".[dev]"
exposcope path/to/build
```

Only local build directories are supported so far, with AWS access key ID
and generic secret detection. Exit codes: 0 no findings, 1 findings,
2 incomplete scan or usage error.

## Development

See [CONTRIBUTING.md](CONTRIBUTING.md) for contribution guidelines.

See [SECURITY.md](SECURITY.md) for responsible security reporting.

See the `docs/` directory for architecture and development documentation.

## Authorization

Only scan systems, applications, and artifacts you own
or have explicit permission to assess.

## License

See the LICENSE file.

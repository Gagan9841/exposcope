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
exposcope https://example.com
exposcope http://localhost:3000 --allow-private
```

Detected: AWS access key IDs, GitHub tokens, Stripe secret keys, private keys,
JWTs (including Supabase key roles) and generic secret assignments. Generic
assignments must be quoted, so unquoted `.env` and YAML values are not found.

For a URL, only that host is requested: the page, the assets it loads,
lazy-loaded chunks and source maps. Assets on other hosts are listed as not
scanned. Chunk names that are assembled at runtime (some Webpack builds) are
not discovered, so scan the build directory too when you have it.

Exit codes: 0 nothing above info severity, 1 findings, 2 incomplete scan or
usage error.

## Development

See [CONTRIBUTING.md](CONTRIBUTING.md) for contribution guidelines.

See [SECURITY.md](SECURITY.md) for responsible security reporting.

See the `docs/` directory for architecture and development documentation.

## Authorization

Only scan systems, applications, and artifacts you own
or have explicit permission to assess.

## License

See the LICENSE file.

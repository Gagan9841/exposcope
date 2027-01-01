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
exposcope app-release.apk
exposcope https://example.com
exposcope http://localhost:3000 --allow-private
```

Detected: AWS access key IDs, GitHub tokens, Stripe secret keys, private keys,
JWTs (including Supabase key roles), Google and Firebase API keys and generic
secret assignments. Generic
assignments must be quoted, so unquoted `.env` and YAML values are not found.

For an APK or AAB, the DEX files, resources, manifest, native libraries (one
CPU type) and assets are read. Compiled code keeps values but not the names
they were assigned to, so there only recognizable formats and URLs are found,
not generic secret assignments. The line number of a binary file is a position
in its list of strings.

For a URL, only that host is requested: the page, the assets it loads,
lazy-loaded chunks and source maps. Assets on other hosts are listed as not
scanned. Chunk names that are assembled at runtime (some Webpack builds) are
not discovered, so scan the build directory too when you have it.

Endpoints are listed too: internal, loopback and non-production hosts, public
API URLs and WebSockets. Credentials, query strings and token-like path
segments are removed from them.

To silence a known false positive, copy its fingerprint from the report into a
file and pass it with `--ignore FILE`. A line can also be `path:<glob>`.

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

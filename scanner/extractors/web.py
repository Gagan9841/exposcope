"""Web application asset extractor.

Responsibilities:
- Retrieve HTML and referenced application assets.
- Discover supported JavaScript, JSON, CSS, and source map files.
- Normalize extracted text and retain source metadata.
- Apply download limits, timeouts, and host restrictions.

Only scan targets that are owned or explicitly authorized.
Prevent unsafe redirects and requests to private/internal addresses.
"""

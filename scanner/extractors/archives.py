"""General archive extraction utilities.

Responsibilities:
- Handle supported ZIP, TAR, and other archive formats.
- Enumerate archive members safely.
- Extract supported text and binary content.
- Preserve original file and archive metadata.

Enforce extraction depth, file count, and decompressed-size
limits. Prevent path traversal and archive bomb attacks.
"""

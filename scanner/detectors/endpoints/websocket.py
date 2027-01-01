"""WebSocket endpoint detector.

Identifies ws:// and wss:// endpoint references in
application assets and configuration files.

Preserve endpoint context and avoid making connections
to discovered endpoints during passive scanning.
"""

"""Firebase configuration exposure detector.

Identifies Firebase project references and potentially
sensitive Firebase-related configuration.

A Firebase API key is not automatically a secret.
Evaluate configuration and security rules separately.
"""

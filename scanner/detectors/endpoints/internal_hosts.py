"""Internal hostname and infrastructure detector.

Identifies references to private IP addresses,
internal hostnames, development domains, and
potentially sensitive infrastructure locations.

A hostname reference alone does not prove exposure
or establish that a service is reachable.
"""

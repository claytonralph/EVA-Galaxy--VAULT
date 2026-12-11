# VAULT 2.0 SDKs

Go SDK v0.2.0 retains its original module path; Python SDK v2.0.0. Both pin the four exact platform engines. Download the matching app, verify its checksum, then point the SDK at the native engine. Archive exchange and basic identity operations are exposed; recovery, rotation and trust management remain desktop workflows. The old acknowledgement parameter remains accepted for compatibility but is not required. See SECURITY.md.

Python: `python -m pip install ./python` or install the supplied wheel. Go: use a local module replace or the published module tag once available. Set VAULT_ENGINE to the absolute native engine path to run SDK tests.

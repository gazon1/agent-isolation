"""Shared fakes, builders and models for the test suite.

Nothing here is a test: `tests/support/` holds the host a test pretends to
have, the builders that wire it together, and the release-evidence model the
gate checks records against. The test modules import from here instead of each
other.
"""

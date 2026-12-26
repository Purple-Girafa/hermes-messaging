"""NATS platform plugin for Hermes Agent.

Keep package import lightweight: pytest/plugin discovery may import this package
without the Hermes gateway runtime importable yet.
"""


def register(*args, **kwargs):
    from .adapter import register as _register

    return _register(*args, **kwargs)

"""remmap-check: zero-dependency thin client for RemMap Check (https://check.remmap.com).

The client contains no scoring logic. Every score, grade and fix file comes from
the RemMap Check service; this package only sends requests and presents results.
"""
from .client import (
    DEFAULT_ENDPOINT,
    SURFACES,
    RemmapError,
    audit,
    fix,
    init_surface,
    safe_write_files,
)

__version__ = "0.3.0"
__all__ = [
    "DEFAULT_ENDPOINT",
    "SURFACES",
    "RemmapError",
    "audit",
    "fix",
    "init_surface",
    "safe_write_files",
    "__version__",
]

"""
ERIS local web console — run an engagement and view its results
(ASR, before/after, false-positives, evidence chain).

No dependencies: stdlib http.server + vanilla JS. Not for remote exposure — it is a local
tool to run and view your own engagements (binds 127.0.0.1 by default).
Run: python -m eris.ui
"""
from .server import serve

__all__ = ["serve"]

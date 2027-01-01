"""bbhx — hybrid Python opener (banner, menu interaktif, launcher, doctor).

Engine action/exploit/payload tetap di PHP (bbhx.php + lib/*.php).
Stdlib-only; gak butuh pip install.
"""

from .core import BBHX_VERSION

__all__ = ["BBHX_VERSION"]

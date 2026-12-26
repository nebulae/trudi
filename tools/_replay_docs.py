"""One-line descriptions of the TRUDI tools, for the replay script's step cards.

Read from the live tool registry (the docstrings are the documentation), so an
analyst who has never used TRUDI sees what `ez.recmd_hive` or `tsk.fls` does
beside the command. Empty when no registry is loaded in this process — the
script is then simply written without the descriptions."""
from __future__ import annotations

import sys

_CACHE: dict | None = None


def _registry():
    for name in ("server", "__main__"):
        mod = sys.modules.get(name)
        if mod is not None and hasattr(mod, "NAMESPACES") and hasattr(mod, "mcp"):
            return mod
    return None


def tool_docs(load: bool = False) -> dict:
    """{mounted tool name: first sentence}. `load=True` imports the server
    module when it is not loaded yet (command-line use)."""
    global _CACHE
    if _CACHE is not None:
        return _CACHE
    srv = _registry()
    if srv is None and load:
        try:
            import server as srv  # noqa: PLC0415
        except Exception:
            srv = None
    if srv is None:
        return {}
    try:
        import asyncio
        from core.slim_descriptions import slim_text
        tools = asyncio.run(srv.mcp.list_tools())
        _CACHE = {t.name: slim_text(t.description or "", cap=150) for t in tools if t.description}
    except Exception:
        return {}
    return _CACHE

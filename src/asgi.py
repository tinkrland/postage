"""`uvicorn src.asgi:app` — the http api without the cli in the way."""
from __future__ import annotations

from .api import create_app
from .config import ensure_tenant
from .db import connect

_conn = connect()
_boot = ensure_tenant(_conn)
app = create_app(_conn, _boot["tenant_id"])

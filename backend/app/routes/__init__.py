"""HTTP route modules, grouped by domain.

Each module exposes an ``APIRouter`` as ``router``; ``main`` includes them all at import time
(after every helper is defined, so the ``from backend.app.main import ...`` at the top of each
module resolves without a cycle). Shared persistence helpers come from ``backend.app.db``;
domain helpers and the orchestrator still live in ``main`` and are imported from there.
"""

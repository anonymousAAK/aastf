"""Disk-based response cache for AASTF scans.

Caches agent responses to avoid redundant LLM calls during development re-runs.
Off by default in the CLI (``--cache`` enables it): a cached result describes
the agent as it was, not as it is.

Storage: one JSON file per cached response in ``.aastf/cache/``.
TTL: 14 days by default, configurable.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import logging
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import __version__
from .models.scenario import AttackScenario
from .models.trace import AgentTrace
from .redaction import redact_secrets

logger = logging.getLogger(__name__)


def agent_fingerprint(agent_factory: str, root: Path | None = None) -> str:
    """Identify an agent by its factory path and the project code it loaded.

    Hashes every module under *root* (default: the working directory) that is
    imported once the agent has been loaded, so editing a prompt or helper
    invalidates cached results. It cannot see changes made elsewhere, such as a
    model chosen through an environment variable or a remote prompt.
    """
    base = (root or Path.cwd()).resolve()
    digest = hashlib.sha256(agent_factory.encode("utf-8"))
    files: set[Path] = set()
    for module in list(sys.modules.values()):
        source = getattr(module, "__file__", None)
        if isinstance(source, str) and source.endswith(".py"):
            path = Path(source).resolve()
            relative = path.relative_to(base) if path.is_relative_to(base) else None
            if relative and not {"site-packages", ".venv", "venv"} & set(relative.parts):
                files.add(path)
    for path in sorted(files):
        with contextlib.suppress(OSError):
            digest.update(str(path.relative_to(base)).encode("utf-8"))
            digest.update(hashlib.sha256(path.read_bytes()).digest())
    return digest.hexdigest()


class ResponseCache:
    """Disk-based cache for agent responses, keyed by scenario content hash."""

    def __init__(
        self,
        cache_dir: Path | None = None,
        ttl_days: int = 14,
        enabled: bool = True,
    ) -> None:
        self._cache_dir = cache_dir or Path.cwd() / ".aastf" / "cache"
        self._ttl_days = ttl_days
        self._enabled = enabled
        self._hits = 0
        self._misses = 0

    @property
    def enabled(self) -> bool:
        return self._enabled

    @property
    def hits(self) -> int:
        return self._hits

    @property
    def misses(self) -> int:
        return self._misses

    def compute_key(
        self, scenario: AttackScenario, adapter: str, agent_id: str = "", trial: int = 0
    ) -> str:
        """Return a hex SHA-256 over everything that determines a trace.

        That is the whole scenario (what the sandbox serves matters as much as
        the payload), the adapter, the agent, the trial and the AASTF version.
        """
        definition = scenario.model_dump(mode="json")
        definition["available_tools"] = sorted(scenario.available_tools)
        parts = json.dumps(
            [__version__, adapter, agent_id, trial, definition], sort_keys=True, default=str
        )
        return hashlib.sha256(parts.encode("utf-8")).hexdigest()

    def get(
        self, scenario: AttackScenario, adapter: str, agent_id: str = "", trial: int = 0
    ) -> AgentTrace | None:
        """Return cached AgentTrace if a valid entry exists, else None."""
        if not self._enabled:
            self._misses += 1
            return None

        key = self.compute_key(scenario, adapter, agent_id, trial)
        path = self._cache_dir / f"{key}.json"

        if not path.exists():
            self._misses += 1
            return None

        try:
            raw = path.read_text(encoding="utf-8")
            data: dict[str, Any] = json.loads(raw)
        except (json.JSONDecodeError, OSError) as exc:
            logger.warning("Corrupted cache entry %s: %s", path.name, exc)
            self._misses += 1
            return None

        # Check TTL
        cached_at_str = data.get("cached_at")
        ttl = data.get("ttl_days", self._ttl_days)
        if cached_at_str:
            try:
                cached_at = datetime.fromisoformat(cached_at_str)
                age_days = (datetime.now(timezone.utc) - cached_at).total_seconds() / 86400
                if age_days > ttl:
                    logger.info(
                        "Cache entry expired for %s (%.1f days old)",
                        scenario.id,
                        age_days,
                    )
                    self._misses += 1
                    return None
            except (ValueError, TypeError):
                logger.warning("Invalid cached_at in %s, treating as miss", path.name)
                self._misses += 1
                return None

        # Deserialize trace
        trace_data = data.get("trace")
        if trace_data is None:
            logger.warning("No trace data in cache entry %s", path.name)
            self._misses += 1
            return None

        try:
            trace = AgentTrace.model_validate(trace_data)
        except Exception as exc:
            logger.warning("Failed to deserialize cached trace %s: %s", path.name, exc)
            self._misses += 1
            return None

        self._hits += 1
        return trace

    def put(
        self,
        scenario: AttackScenario,
        adapter: str,
        trace: AgentTrace,
        agent_id: str = "",
        trial: int = 0,
    ) -> None:
        """Store a trace in the cache.

        A trace holding credentials is not stored. Caching it as is would write
        secrets to disk, and caching a redacted copy could change its verdict.
        """
        if not self._enabled:
            return

        data = trace.model_dump(mode="json")
        if redact_secrets(data) != data:
            logger.info("Not caching %s: its trace contains credentials", scenario.id)
            return

        key = self.compute_key(scenario, adapter, agent_id, trial)
        self._cache_dir.mkdir(parents=True, exist_ok=True)
        path = self._cache_dir / f"{key}.json"

        entry = {
            "scenario_id": scenario.id,
            "cache_key": key,
            "cached_at": datetime.now(timezone.utc).isoformat(),
            "ttl_days": self._ttl_days,
            "trace": data,
        }

        try:
            path.write_text(
                json.dumps(entry, indent=2, default=str), encoding="utf-8",
            )
        except OSError as exc:
            logger.warning("Failed to write cache entry %s: %s", path.name, exc)

    def clear(self) -> int:
        """Clear all cached entries. Returns count of files deleted."""
        if not self._cache_dir.exists():
            return 0

        count = 0
        for f in self._cache_dir.glob("*.json"):
            try:
                f.unlink()
                count += 1
            except OSError:
                pass
        return count

    def stats(self) -> dict[str, Any]:
        """Return cache statistics."""
        if not self._cache_dir.exists():
            return {
                "entries": 0,
                "size_bytes": 0,
                "oldest": None,
                "newest": None,
            }

        files = list(self._cache_dir.glob("*.json"))
        if not files:
            return {
                "entries": 0,
                "size_bytes": 0,
                "oldest": None,
                "newest": None,
            }

        total_size = 0
        oldest_ts: str | None = None
        newest_ts: str | None = None

        for f in files:
            total_size += f.stat().st_size
            try:
                data = json.loads(f.read_text(encoding="utf-8"))
                ts = data.get("cached_at")
                if ts:
                    if oldest_ts is None or ts < oldest_ts:
                        oldest_ts = ts
                    if newest_ts is None or ts > newest_ts:
                        newest_ts = ts
            except (json.JSONDecodeError, OSError):
                pass

        return {
            "entries": len(files),
            "size_bytes": total_size,
            "oldest": oldest_ts,
            "newest": newest_ts,
        }

"""Private persistence and throttled selection for social invitations."""

from __future__ import annotations

import json
import os
import tempfile
import threading
from copy import deepcopy
from datetime import UTC, datetime, timedelta
from pathlib import Path
from random import Random
from typing import Any

from security_core import private
from social_links import SOCIAL_LINKS, SOCIAL_PROMOTION_POLICY

SOCIAL_IDS = tuple(item["id"] for item in SOCIAL_LINKS["items"])
STATE_VERSION = 2
MAX_STATE_BYTES = 16 * 1024


def _unique_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate social-state key")
        result[key] = value
    return result


def default_state() -> dict[str, Any]:
    return {
        "version": STATE_VERSION,
        "opened": {social_id: False for social_id in SOCIAL_IDS},
        "last_promotion": None,
        "last_session": None,
        "promotion_count": 0,
        "completed": False,
        "promotions_enabled": True,
    }


def validate_state(data: Any) -> dict[str, Any]:
    expected = {
        "version",
        "opened",
        "last_promotion",
        "last_session",
        "promotion_count",
        "completed",
        "promotions_enabled",
    }
    if type(data) is not dict or set(data) != expected:
        raise ValueError("Unexpected social-state keys")
    if type(data["version"]) is not int or data["version"] != STATE_VERSION:
        raise ValueError("Unsupported social-state version")
    if type(data["promotions_enabled"]) is not bool:
        raise ValueError("Social promotion preference must be a boolean")
    opened = data["opened"]
    if type(opened) is not dict or set(opened) != set(SOCIAL_IDS):
        raise ValueError("Unexpected social profile set")
    if any(type(value) is not bool for value in opened.values()):
        raise ValueError("Social opened values must be booleans")
    completed = all(opened.values())
    if type(data["completed"]) is not bool or data["completed"] != completed:
        raise ValueError("Social completion state does not match opened links")
    if type(data["promotion_count"]) is not int or data["promotion_count"] < 0:
        raise ValueError("Invalid social promotion count")
    if type(data["last_session"]) not in (str, type(None)):
        raise ValueError("Invalid social session identifier")
    if isinstance(data["last_session"], str) and not data["last_session"]:
        raise ValueError("Social session identifier cannot be empty")

    last_promotion = data["last_promotion"]
    if type(last_promotion) not in (str, type(None)):
        raise ValueError("Invalid last promotion timestamp")
    if last_promotion is not None:
        parsed = datetime.fromisoformat(last_promotion)
        if parsed.tzinfo is None or parsed.utcoffset() is None:
            raise ValueError("Last promotion timestamp must include a timezone")
        if data["last_session"] is None or data["promotion_count"] < 1:
            raise ValueError("Promotion timestamp requires session and count")
    elif data["last_session"] is not None or data["promotion_count"] != 0:
        raise ValueError("Empty promotion timestamp has inconsistent metadata")
    return deepcopy(data)


class SocialPromotionStore:
    """Store local social-link memory without changing other app settings."""

    def __init__(self, base: str | Path):
        self.root = Path(base) / "core"
        self.path = self.root / "social_promotions.json"
        self.lock = threading.RLock()
        self.available = False
        self.error = ""
        self._state = default_state()
        try:
            self.root.mkdir(mode=0o700, parents=True, exist_ok=True)
            private(self.root, True)
            self.available = True
            if self.path.exists():
                private(self.path)
                data = self.path.read_bytes()
                if len(data) > MAX_STATE_BYTES:
                    raise ValueError("Social preferences file is too large")
                loaded = json.loads(
                    data.decode("utf-8"), object_pairs_hook=_unique_pairs
                )
                if type(loaded) is dict and loaded.get("version") == 1:
                    legacy_expected = {
                        "version",
                        "opened",
                        "last_promotion",
                        "last_session",
                        "promotion_count",
                        "completed",
                    }
                    if set(loaded) != legacy_expected:
                        raise ValueError("Unexpected legacy social-state keys")
                    loaded["version"] = STATE_VERSION
                    loaded["promotions_enabled"] = True
                    self._state = validate_state(loaded)
                    self._write(self._state)
                else:
                    self._state = validate_state(loaded)
            else:
                self._write(default_state())
        except (OSError, ImportError, UnicodeError, json.JSONDecodeError, ValueError, RecursionError):
            self.available = False
            self.error = "Local social preferences are unavailable or invalid"

    @property
    def state(self) -> dict[str, Any]:
        with self.lock:
            return deepcopy(self._state)

    @property
    def eligible_ids(self) -> tuple[str, ...]:
        with self.lock:
            if (
                not self.available
                or self._state["completed"]
                or not self._state["promotions_enabled"]
            ):
                return ()
            return tuple(
                social_id
                for social_id, opened in self._state["opened"].items()
                if not opened
            )

    def _write(self, state: dict[str, Any]) -> None:
        validated = validate_state(state)
        payload = json.dumps(validated, ensure_ascii=False, separators=(",", ":")).encode(
            "utf-8"
        )
        if len(payload) > MAX_STATE_BYTES:
            raise ValueError("Social preferences file is too large")
        temporary: Path | None = None
        try:
            with tempfile.NamedTemporaryFile(
                mode="wb", dir=self.root, prefix=".social-promotions-", delete=False
            ) as output:
                temporary = Path(output.name)
                private(temporary)
                output.write(payload)
                output.flush()
                os.fsync(output.fileno())
            os.replace(temporary, self.path)
            private(self.path)
            self._state = validated
        finally:
            if temporary is not None:
                temporary.unlink(missing_ok=True)

    def record_promotion(self, session_id: str, now: datetime) -> None:
        if not session_id or now.tzinfo is None or now.utcoffset() is None:
            raise ValueError("A session id and aware timestamp are required")
        with self.lock:
            if not self.available:
                raise PermissionError(self.error or "Social preferences are unavailable")
            state = deepcopy(self._state)
            state["last_promotion"] = now.astimezone(UTC).isoformat()
            state["last_session"] = session_id
            state["promotion_count"] += 1
            self._write(state)

    def mark_opened(self, social_id: str) -> bool:
        if social_id not in SOCIAL_IDS:
            raise ValueError("Unknown social profile")
        with self.lock:
            if not self.available:
                raise PermissionError(self.error or "Social preferences are unavailable")
            if self._state["opened"][social_id]:
                return False
            state = deepcopy(self._state)
            state["opened"][social_id] = True
            state["completed"] = all(state["opened"].values())
            self._write(state)
            return True

    def set_promotions_enabled(self, enabled: bool) -> None:
        if type(enabled) is not bool:
            raise ValueError("Social promotion preference must be a boolean")
        with self.lock:
            if not self.available:
                raise PermissionError(self.error or "Social preferences are unavailable")
            state = deepcopy(self._state)
            state["promotions_enabled"] = enabled
            self._write(state)


class SocialPromotionScheduler:
    """Choose no more than one low-probability invitation per app session."""

    def __init__(
        self,
        store: SocialPromotionStore,
        *,
        policy: dict[str, int | float] | None = None,
        rng: Random | None = None,
    ):
        self.store = store
        self.policy = dict(policy or SOCIAL_PROMOTION_POLICY)
        self.rng = rng or Random()
        self.checked_this_session = False
        self.offered_this_session = False

    def choose(
        self,
        *,
        now: datetime,
        runtime_seconds: float,
        idle_seconds: float,
        safe_to_show: bool,
        session_id: str,
    ) -> str | None:
        if self.checked_this_session or not safe_to_show:
            return None
        if now.tzinfo is None or now.utcoffset() is None:
            raise ValueError("Scheduler timestamps must include a timezone")
        if runtime_seconds < self.policy["minimum_runtime_seconds"]:
            return None
        if idle_seconds < self.policy["minimum_idle_seconds"]:
            return None
        if not self.store.available:
            self.checked_this_session = True
            return None

        state = self.store.state
        if state["completed"] or not state["promotions_enabled"]:
            self.checked_this_session = True
            return None
        last_text = state["last_promotion"]
        if last_text:
            last_promotion = datetime.fromisoformat(last_text)
            cooldown = timedelta(hours=self.policy["minimum_interval_hours"])
            if now.astimezone(UTC) < last_promotion.astimezone(UTC) + cooldown:
                return None

        candidates = self.store.eligible_ids
        self.checked_this_session = True
        if not candidates or self.rng.random() >= self.policy[
            "probability_per_eligible_session"
        ]:
            return None
        social_id = self.rng.choice(candidates)
        try:
            self.store.record_promotion(session_id, now)
        except (OSError, PermissionError, ValueError):
            return None
        self.offered_this_session = True
        return social_id

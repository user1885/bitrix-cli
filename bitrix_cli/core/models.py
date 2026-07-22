"""Data models: the token set and the storage profile."""

from __future__ import annotations

import time
from dataclasses import asdict, dataclass, field, fields
from datetime import UTC, datetime
from typing import Any

# Fields whose values must never be printed in full without --reveal.
SECRET_FIELDS = frozenset({"access_token", "refresh_token", "client_secret"})


@dataclass(slots=True)
class TokenSet:
    """The token endpoint response plus derived fields."""

    access_token: str | None = None
    refresh_token: str | None = None
    expires_in: int | None = None
    expires: int | None = None
    scope: str | None = None
    domain: str | None = None
    server_endpoint: str | None = None
    client_endpoint: str | None = None
    member_id: str | None = None
    user_id: int | None = None
    status: str | None = None
    # Where the token came from: cache | refresh_token | authorization_code
    source: str = "unknown"
    extra: dict[str, Any] = field(default_factory=dict, repr=False)

    @classmethod
    def from_response(cls, payload: dict[str, Any], *, source: str) -> TokenSet:
        known = {f.name for f in fields(cls)} - {"source", "extra"}
        kwargs: dict[str, Any] = {k: v for k, v in payload.items() if k in known}
        extra = {k: v for k, v in payload.items() if k not in known}

        for int_field in ("expires_in", "expires", "user_id"):
            if kwargs.get(int_field) is not None:
                try:
                    kwargs[int_field] = int(kwargs[int_field])
                except (TypeError, ValueError):
                    kwargs[int_field] = None

        # Some portals return only expires_in — rebuild the absolute timestamp from it.
        if kwargs.get("expires") is None and kwargs.get("expires_in") is not None:
            kwargs["expires"] = int(time.time()) + kwargs["expires_in"]

        return cls(**kwargs, source=source, extra=extra)

    @property
    def expires_at(self) -> str | None:
        """ISO-8601 form of `expires` — friendlier to humans than unix time."""
        if self.expires is None:
            return None
        return datetime.fromtimestamp(self.expires, tz=UTC).isoformat()

    def is_alive(self, *, leeway: int = 60) -> bool:
        """The token is still usable, with `leeway` seconds to spare."""
        if not self.access_token or self.expires is None:
            return False
        return self.expires - leeway > time.time()

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        extra = data.pop("extra")
        data["expires_at"] = self.expires_at
        data.update(extra)
        return {k: v for k, v in data.items() if v is not None}

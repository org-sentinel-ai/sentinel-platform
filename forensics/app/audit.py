"""Append-only audit log for every Claude call.

Each record captures: request hash, response hash, cost, tenant id,
timestamp. Records are immutable by convention (we never re-open the
file in append+truncate mode) and replicated to a MinIO bucket with
Object Lock semantics on success. On MinIO failure we fall back to a
local file under ``$AUDIT_DIR`` (default ``/var/lib/sentinel/audit``).
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import threading
import time
from pathlib import Path
from typing import Any, Dict


log = logging.getLogger(__name__)


class AuditLog:
    """Best-effort durable audit sink."""

    def __init__(self, *, local_dir: str | None = None, bucket: str | None = None):
        self.local_dir = Path(local_dir or os.environ.get("AUDIT_DIR", "/var/lib/sentinel/audit"))
        try:
            self.local_dir.mkdir(parents=True, exist_ok=True)
        except PermissionError:
            # Container may be locked down; fall back to /tmp.
            self.local_dir = Path("/tmp/sentinel-audit")
            self.local_dir.mkdir(parents=True, exist_ok=True)
        self.bucket = bucket or os.environ.get("AUDIT_BUCKET", "sentinel-audit")
        self._backoff_until = 0.0
        self._lock = threading.Lock()
        self._minio = self._try_init_minio()

    # ------------------------------------------------------------------
    def _try_init_minio(self):
        endpoint = os.environ.get("MINIO_ENDPOINT")
        if not endpoint:
            return None
        try:
            from minio import Minio  # noqa: WPS433 (deferred import)
            client = Minio(
                endpoint,
                access_key=os.environ.get("MINIO_ACCESS_KEY", "sentinel"),
                secret_key=os.environ.get("MINIO_SECRET_KEY", "sentinel123"),
                secure=os.environ.get("MINIO_SECURE", "false").lower() == "true",
            )
            if not client.bucket_exists(self.bucket):
                client.make_bucket(self.bucket, object_lock=True)
            return client
        except Exception as e:  # broad catch on purpose: any MinIO failure = degrade
            log.warning("minio init failed, falling back to local file: %s", e)
            return None

    # ------------------------------------------------------------------
    def record_call(self, *, tenant_id: str, request: Any, response: Any, cost_usd: float) -> None:
        req_hash = self._hash(request)
        resp_hash = self._hash(response)
        entry: Dict[str, Any] = {
            "ts": int(time.time()),
            "tenant_id": tenant_id,
            "request_sha256": req_hash,
            "response_sha256": resp_hash,
            "cost_usd": cost_usd,
        }
        line = json.dumps(entry, sort_keys=True) + "\n"
        self._append_local(line, entry)
        self._maybe_replicate(line, entry)

    # ------------------------------------------------------------------
    def _append_local(self, line: str, entry: Dict[str, Any]) -> None:
        """Atomic append.  Each day gets its own append-only file."""
        day = time.strftime("%Y-%m-%d", time.gmtime(entry["ts"]))
        path = self.local_dir / f"audit-{day}.jsonl"
        with self._lock:
            with open(path, "a", encoding="utf-8") as fh:
                fh.write(line)
                fh.flush()
                os.fsync(fh.fileno())

    def _maybe_replicate(self, line: str, entry: Dict[str, Any]) -> None:
        """Best-effort MinIO replication with exponential backoff."""
        if self._minio is None or time.time() < self._backoff_until:
            return
        try:
            from io import BytesIO  # noqa: WPS433
            payload = line.encode()
            key = f"{entry['tenant_id']}/{entry['ts']}-{entry['request_sha256'][:8]}.json"
            self._minio.put_object(
                self.bucket,
                key,
                BytesIO(payload),
                length=len(payload),
                content_type="application/json",
            )
        except Exception as e:
            log.warning("minio replicate failed; backing off: %s", e)
            # 60-second cooldown so we don't hammer a downed MinIO.
            self._backoff_until = time.time() + 60

    # ------------------------------------------------------------------
    @staticmethod
    def _hash(value: Any) -> str:
        if isinstance(value, (bytes, bytearray)):
            data = bytes(value)
        elif isinstance(value, str):
            data = value.encode()
        else:
            data = json.dumps(value, sort_keys=True, default=str).encode()
        return hashlib.sha256(data).hexdigest()

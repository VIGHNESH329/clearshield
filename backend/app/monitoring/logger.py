from datetime import datetime, timezone
import json
from pathlib import Path
from threading import Lock
from typing import Any, Optional
import uuid

from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.models.security import AuditLog, SecurityEvent

_log_lock = Lock()


def _serialize_uuid(value: Optional[uuid.UUID]) -> Optional[str]:
    return str(value) if value is not None else None


def append_jsonl_event(payload: dict[str, Any]) -> None:
    """Append a structured security event record to the centralized JSONL log file."""
    log_path = Path(get_settings().SECURITY_LOG_PATH)
    log_path.parent.mkdir(parents=True, exist_ok=True)
    line = json.dumps(payload, default=str, ensure_ascii=False)
    with _log_lock:
        with log_path.open("a", encoding="utf-8") as fp:
            fp.write(line + "\n")


def record_audit_log(
    db: Session,
    *,
    action: str,
    resource_type: str,
    resource_id: Optional[str] = None,
    outcome: str = "success",
    tenant_id: Optional[uuid.UUID] = None,
    actor_user_id: Optional[uuid.UUID] = None,
    ip_address: Optional[str] = None,
    user_agent: Optional[str] = None,
    details: Optional[dict[str, Any]] = None,
) -> AuditLog:
    entry = AuditLog(
        tenant_id=tenant_id,
        actor_user_id=actor_user_id,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        outcome=outcome,
        ip_address=ip_address,
        user_agent=user_agent[:512] if user_agent else None,
        details=details or {},
    )
    db.add(entry)
    db.flush()
    return entry


def record_security_event(
    db: Session,
    *,
    event_type: str,
    category: str,
    severity: str,
    message: str,
    tenant_id: Optional[uuid.UUID] = None,
    user_id: Optional[uuid.UUID] = None,
    source_ip: Optional[str] = None,
    endpoint: Optional[str] = None,
    metadata: Optional[dict[str, Any]] = None,
) -> SecurityEvent:
    occurred_at = datetime.now(timezone.utc)
    meta = metadata or {}
    event = SecurityEvent(
        tenant_id=tenant_id,
        user_id=user_id,
        event_type=event_type,
        category=category,
        severity=severity,
        source_ip=source_ip,
        endpoint=endpoint,
        message=message,
        metadata_json=meta,
        occurred_at=occurred_at,
    )
    db.add(event)
    db.flush()

    append_jsonl_event(
        {
            "event_id": str(event.id),
            "timestamp": occurred_at.isoformat(),
            "tenant_id": _serialize_uuid(tenant_id),
            "user_id": _serialize_uuid(user_id),
            "event_type": event_type,
            "category": category,
            "severity": severity,
            "source_ip": source_ip,
            "endpoint": endpoint,
            "message": message,
            "metadata": meta,
        }
    )
    return event

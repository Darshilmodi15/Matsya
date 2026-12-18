from datetime import datetime, timezone
import json
import logging
from typing import List

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from sqlalchemy.orm import Session

from app.db.models import AuditLog, Conversation
from app.db.session import get_db
from app.models.chat_models import ConversationSummary, CreateConversationRequest, UpdateConversationRequest
from app.models.user_models import UserProfile
from app.routers.auth import get_current_user_from_header
from app.services.auth.ip_retention import truncate_ip_address
from app.services.chat_service import chat_storage_service
from app.services.rate_limit import get_client_ip, rate_limiter

logger = logging.getLogger("orca")

router = APIRouter(prefix="/api/conversations", tags=["User-owned conversations"])


def _audit_foreign_conversation_attempt(
    db: Session,
    *,
    actor_user_id: str,
    conversation_id: str,
    method: str,
    client_ip: str,
) -> None:
    """Record an audit trail if an authenticated caller targets another user's conversation ID."""
    foreign = (
        db.query(Conversation.user_id)
        .filter(Conversation.id == conversation_id, Conversation.user_id != actor_user_id)
        .first()
    )
    if foreign is None:
        return
    truncated_ip = truncate_ip_address(client_ip)
    db.add(
        AuditLog(
            user_id=actor_user_id,
            action="CROSS_ACCOUNT_CONVERSATION_ACCESS_ATTEMPT",
            resource_type="conversation",
            resource_id=conversation_id[:100],
            details_json=json.dumps({"method": method, "target_owned_by_other_user": True}),
            ip_address=truncated_ip[:50] if truncated_ip else None,
            created_at=datetime.now(timezone.utc),
        )
    )
    db.commit()
    logger.warning(
        "Cross-account conversation %s attempt blocked (actor=%s, conversation=%s)",
        method,
        actor_user_id,
        conversation_id[:16],
    )


@router.get("", response_model=List[ConversationSummary])
def list_conversations(
    limit: int = Query(50, ge=1, le=100),
    user: UserProfile = Depends(get_current_user_from_header),
    db: Session = Depends(get_db),
):
    try:
        return chat_storage_service.list(db, user.id, limit)
    except Exception as err:
        logger.warning("list_conversations db warning: %s", err)
        raise HTTPException(status_code=503, detail="Conversation storage unavailable.") from err


@router.post("", response_model=ConversationSummary, status_code=status.HTTP_201_CREATED)
def create_conversation(
    request: CreateConversationRequest,
    user: UserProfile = Depends(get_current_user_from_header),
    db: Session = Depends(get_db),
):
    try:
        row = chat_storage_service.create(db, user.id, request.title)
        db.commit()
        db.refresh(row)
        return chat_storage_service.serialize(row)
    except Exception as err:
        db.rollback()
        raise HTTPException(status_code=503, detail="Conversation storage unavailable.") from err


@router.get("/{conversation_id}", response_model=ConversationSummary)
def get_conversation(
    conversation_id: str,
    req: Request,
    user: UserProfile = Depends(get_current_user_from_header),
    db: Session = Depends(get_db),
):
    rate_limiter.check("conversation_access", user.id, limit=120, window_seconds=60)
    result = chat_storage_service.get(db, user.id, conversation_id)
    if not result:
        _audit_foreign_conversation_attempt(
            db,
            actor_user_id=user.id,
            conversation_id=conversation_id,
            method="GET",
            client_ip=get_client_ip(req),
        )
        raise HTTPException(status_code=404, detail="Conversation not found")
    return result


@router.patch("/{conversation_id}", response_model=ConversationSummary)
def rename_conversation(
    conversation_id: str,
    request: UpdateConversationRequest,
    req: Request,
    user: UserProfile = Depends(get_current_user_from_header),
    db: Session = Depends(get_db),
):
    rate_limiter.check("conversation_access", user.id, limit=120, window_seconds=60)
    result = chat_storage_service.rename(db, user.id, conversation_id, request.title)
    if not result:
        _audit_foreign_conversation_attempt(
            db,
            actor_user_id=user.id,
            conversation_id=conversation_id,
            method="PATCH",
            client_ip=get_client_ip(req),
        )
        raise HTTPException(status_code=404, detail="Conversation not found")
    db.commit()
    return result


@router.delete("/{conversation_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_conversation(
    conversation_id: str,
    req: Request,
    user: UserProfile = Depends(get_current_user_from_header),
    db: Session = Depends(get_db),
):
    rate_limiter.check("conversation_access", user.id, limit=120, window_seconds=60)
    if not chat_storage_service.delete(db, user.id, conversation_id):
        _audit_foreign_conversation_attempt(
            db,
            actor_user_id=user.id,
            conversation_id=conversation_id,
            method="DELETE",
            client_ip=get_client_ip(req),
        )
        raise HTTPException(status_code=404, detail="Conversation not found")
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)

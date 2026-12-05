from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.api.deps import get_current_user
from app.core.database import get_db
from app.models.alert import Alert
from app.models.ticket import Ticket
from app.models.user import User
from app.schemas.ai import (
    AiChatOut,
    AiChatRequest,
    AiRuleOut,
    AiRuleRequest,
    AiStatusOut,
    AiTicketOut,
    AiTicketRequest,
    AiTriageOut,
    AiTriageRequest,
)
from app.services import ai as ai_service
from app.services.audit import record_audit

router = APIRouter(prefix="/ai", tags=["AI Assistant"])


@router.get("/status", response_model=AiStatusOut)
def get_ai_status(current_user: User = Depends(get_current_user)):
    return ai_service.ai_status()


@router.post("/triage-alert", response_model=AiTriageOut)
def triage_alert(
    body: AiTriageRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    alert = db.query(Alert).filter(
        Alert.id == body.alert_id,
        Alert.organization_id == current_user.organization_id,
    ).first()
    if alert is None:
        raise HTTPException(status_code=404, detail="Alert not found")

    result = ai_service.triage_alert(db, current_user.organization_id, alert)
    record_audit(
        db,
        organization_id=current_user.organization_id,
        action="ai.triage",
        category="ai",
        actor=current_user,
        target_type="alert",
        target_id=str(alert.id),
        details=f"AI triage ({result['engine']}) for alert '{alert.title}' -> {result['verdict']} ({result['risk_score']}/100)",
    )
    db.commit()
    return result


@router.post("/summarize-ticket", response_model=AiTicketOut)
def summarize_ticket(
    body: AiTicketRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    ticket = db.query(Ticket).filter(
        Ticket.id == body.ticket_id,
        Ticket.organization_id == current_user.organization_id,
    ).first()
    if ticket is None:
        raise HTTPException(status_code=404, detail="Ticket not found")

    result = ai_service.summarize_ticket(db, ticket)
    record_audit(
        db,
        organization_id=current_user.organization_id,
        action="ai.ticket_summary",
        category="ai",
        actor=current_user,
        target_type="ticket",
        target_id=str(ticket.id),
        details=f"AI incident summary ({result['engine']}) for {ticket.key}",
    )
    db.commit()
    return result


@router.post("/suggest-rule", response_model=AiRuleOut)
def suggest_rule(
    body: AiRuleRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    result = ai_service.suggest_rule(body.prompt)
    record_audit(
        db,
        organization_id=current_user.organization_id,
        action="ai.rule_suggest",
        category="ai",
        actor=current_user,
        target_type="rule",
        details=f"AI rule draft ({result['engine']}): {result['rule']['name']}",
    )
    db.commit()
    return result


@router.post("/chat", response_model=AiChatOut)
def ai_chat(
    body: AiChatRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    result = ai_service.chat(db, current_user.organization_id, body.message)
    record_audit(
        db,
        organization_id=current_user.organization_id,
        action="ai.chat",
        category="ai",
        actor=current_user,
        details=f"AI copilot query ({result['engine']}): {body.message[:100]}",
    )
    db.commit()
    return result

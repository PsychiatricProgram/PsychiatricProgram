from __future__ import annotations

from datetime import datetime, timedelta
from secrets import token_urlsafe

from fastapi import Depends, FastAPI, Header, HTTPException, status
from sqlalchemy.orm import Session

from .config import settings
from .db import get_db, init_db
from .models import (
    Appointment,
    AppointmentStatus,
    AuditLog,
    Chart,
    ClinicalNote,
    Intake,
    IntakeStatus,
    Patient,
    Role,
    StaffInvite,
    Task,
    User,
)
from .rbac import require_permission
from .schemas import (
    BookingRequest,
    BookingResponse,
    ClinicalNoteCreate,
    ClinicalNoteResponse,
    ClinicalNoteStatusResponse,
    ClinicalNoteTransition,
    IntakeUpdateRequest,
    StaffInviteCreate,
    StaffInviteResponse,
    TaskQueueItem,
    TemplateListItem,
    TemplatePayload,
    AppointmentCompletionResponse,
    TokenResponse,
    UserCreate,
    UserLogin,
)
from .security import create_access_token, decode_access_token, hash_password, verify_password
from .services.clinical_templates import get_template, list_templates
from .services.notes import transition_note
from .services.workflow import complete_appointment_and_queue_follow_up

app = FastAPI(title=settings.app_name, version=settings.app_version)
init_db()


def write_audit_log(
    db: Session,
    actor_user_id: int | None,
    event_type: str,
    object_type: str,
    object_id: str,
    details: str,
) -> None:
    db.add(
        AuditLog(
            actor_user_id=actor_user_id,
            event_type=event_type,
            object_type=object_type,
            object_id=object_id,
            details=details,
        )
    )


def get_current_user(
    authorization: str | None = Header(default=None), db: Session = Depends(get_db)
) -> User:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Missing bearer token")

    token = authorization.replace("Bearer ", "", 1)
    try:
        payload = decode_access_token(token)
        user_id = int(payload["sub"])
    except (ValueError, KeyError):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid access token")

    user = db.get(User, user_id)
    if not user or not user.is_active:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Inactive or unknown user")
    return user


def enforce_invite_policy(db: Session, payload: UserCreate) -> None:
    if payload.role == Role.PATIENT:
        return

    if payload.role not in {Role.STAFF, Role.PROVIDER, Role.ADMIN}:
        raise HTTPException(status_code=400, detail="Unsupported role")

    if not payload.invite_token:
        raise HTTPException(status_code=403, detail="Invite token required for non-patient roles")

    invite = db.query(StaffInvite).filter(StaffInvite.token == payload.invite_token).first()
    if not invite:
        raise HTTPException(status_code=403, detail="Invalid invite token")
    if invite.accepted_at is not None:
        raise HTTPException(status_code=403, detail="Invite already used")
    if invite.expires_at < datetime.utcnow():
        raise HTTPException(status_code=403, detail="Invite expired")
    if invite.email.lower() != payload.email.lower() or invite.role != payload.role:
        raise HTTPException(status_code=403, detail="Invite token does not match user details")

    invite.accepted_at = datetime.utcnow()


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "service": "valley-vista-ehr-api"}


@app.post("/auth/register", response_model=TokenResponse)
def register(payload: UserCreate, db: Session = Depends(get_db)) -> TokenResponse:
    existing = db.query(User).filter(User.email == payload.email).first()
    if existing:
        raise HTTPException(status_code=409, detail="Email already registered")

    enforce_invite_policy(db, payload)

    user = User(email=payload.email, password_hash=hash_password(payload.password), role=payload.role)
    db.add(user)
    db.flush()
    write_audit_log(db, user.id, "auth.register", "user", str(user.id), f"role={user.role}")
    db.commit()
    return TokenResponse(access_token=create_access_token(str(user.id), user.role.value))


@app.post("/auth/login", response_model=TokenResponse)
def login(payload: UserLogin, db: Session = Depends(get_db)) -> TokenResponse:
    user = db.query(User).filter(User.email == payload.email).first()
    if not user or not verify_password(payload.password, user.password_hash):
        raise HTTPException(status_code=401, detail="Invalid credentials")

    write_audit_log(db, user.id, "auth.login", "user", str(user.id), "Successful login")
    db.commit()
    return TokenResponse(access_token=create_access_token(str(user.id), user.role.value))


@app.post("/admin/staff-invites", response_model=StaffInviteResponse)
def create_staff_invite(
    payload: StaffInviteCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> StaffInviteResponse:
    require_permission(current_user.role, "user:invite")

    if payload.role not in {Role.STAFF, Role.PROVIDER, Role.ADMIN}:
        raise HTTPException(status_code=400, detail="Can only invite staff/provider/admin roles")

    invite = StaffInvite(
        email=payload.email,
        role=payload.role,
        token=token_urlsafe(32),
        expires_at=datetime.utcnow() + timedelta(hours=72),
        created_by_user_id=current_user.id,
    )
    db.add(invite)
    db.flush()

    write_audit_log(db, current_user.id, "staff_invite.created", "staff_invite", str(invite.id), payload.email)
    db.commit()

    return StaffInviteResponse(invite_id=invite.id, token=invite.token, expires_at=invite.expires_at)


@app.post("/bookings", response_model=BookingResponse)
def create_booking(
    payload: BookingRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> BookingResponse:
    require_permission(current_user.role, "booking:create")

    patient = (
        db.query(Patient)
        .filter(Patient.email == payload.email, Patient.legal_name == payload.legal_name)
        .first()
    )
    if not patient:
        patient = Patient(
            external_id=f"VV-{int(datetime.utcnow().timestamp())}",
            legal_name=payload.legal_name,
            email=payload.email,
            phone=payload.phone,
            state_of_care=payload.state_of_care,
        )
        db.add(patient)
        db.flush()

    appointment = Appointment(
        patient_id=patient.id,
        service_line=payload.service_line,
        scheduled_start=payload.scheduled_start,
        status=AppointmentStatus.PENDING_REVIEW,
    )
    db.add(appointment)
    db.flush()

    intake = Intake(patient_id=patient.id, status=IntakeStatus.NOT_STARTED)
    db.add(intake)
    db.flush()

    chart = db.query(Chart).filter(Chart.patient_id == patient.id).first()
    if not chart:
        chart = Chart(patient_id=patient.id, risk_flags_json='{"suicide_risk": "unknown"}')
        db.add(chart)
        db.flush()

    db.add_all(
        [
            Task(
                task_type="intake_review",
                patient_id=patient.id,
                assignee_role=Role.STAFF,
                description="Validate registration, insurance, and consent packet completion",
            ),
            Task(
                task_type="new_eval_prep",
                patient_id=patient.id,
                assignee_role=Role.PROVIDER,
                description="Review psychiatric intake before first evaluation",
            ),
        ]
    )

    write_audit_log(
        db,
        current_user.id,
        "booking.created",
        "appointment",
        str(appointment.id),
        f"patient_id={patient.id};intake_id={intake.id};chart_id={chart.id}",
    )
    db.commit()

    return BookingResponse(
        patient_id=patient.id,
        appointment_id=appointment.id,
        intake_id=intake.id,
        chart_id=chart.id,
        appointment_status=appointment.status,
        intake_status=intake.status,
    )


@app.patch("/intakes/{intake_id}")
def update_intake(
    intake_id: int,
    payload: IntakeUpdateRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> dict[str, str]:
    require_permission(current_user.role, "intake:update")

    intake = db.get(Intake, intake_id)
    if not intake:
        raise HTTPException(status_code=404, detail="Intake not found")

    for field_name, field_value in payload.model_dump(exclude_none=True).items():
        setattr(intake, field_name, field_value)

    write_audit_log(
        db,
        current_user.id,
        "intake.updated",
        "intake",
        str(intake.id),
        f"status={intake.status};consent={intake.consent_signed};hipaa={intake.hipaa_acknowledged}",
    )
    db.commit()
    return {"status": "updated"}


@app.post("/clinical-notes", response_model=ClinicalNoteResponse)
def create_clinical_note(
    payload: ClinicalNoteCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> ClinicalNoteResponse:
    require_permission(current_user.role, "note:create")

    chart = db.get(Chart, payload.chart_id)
    if not chart:
        raise HTTPException(status_code=404, detail="Chart not found")

    note = ClinicalNote(
        chart_id=payload.chart_id,
        author_user_id=current_user.id,
        template_type=payload.template_type,
        content_json=payload.content_json,
    )
    db.add(note)
    db.flush()

    write_audit_log(db, current_user.id, "note.created", "clinical_note", str(note.id), payload.template_type)
    db.commit()

    return ClinicalNoteResponse(
        id=note.id,
        chart_id=note.chart_id,
        template_type=note.template_type,
        status=note.status,
        created_at=note.created_at,
    )


@app.post("/clinical-notes/{note_id}/status", response_model=ClinicalNoteStatusResponse)
def update_clinical_note_status(
    note_id: int,
    payload: ClinicalNoteTransition,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> ClinicalNoteStatusResponse:
    require_permission(current_user.role, "note:transition")
    note = db.get(ClinicalNote, note_id)
    if not note:
        raise HTTPException(status_code=404, detail="Clinical note not found")

    transition_note(note, payload.status, actor_user_id=current_user.id)
    write_audit_log(
        db,
        current_user.id,
        f"note.{note.status.value}",
        "clinical_note",
        str(note.id),
        f"status={note.status.value}",
    )
    db.commit()
    return ClinicalNoteStatusResponse(
        id=note.id,
        status=note.status,
        signed_at=note.signed_at,
        locked_at=note.locked_at,
    )


@app.get("/clinical-templates", response_model=list[TemplateListItem])
def get_clinical_templates(
    current_user: User = Depends(get_current_user),
) -> list[TemplateListItem]:
    require_permission(current_user.role, "note:create")
    return [TemplateListItem(**item) for item in list_templates()]


@app.get("/clinical-templates/{template_key}", response_model=TemplatePayload)
def get_clinical_template_detail(
    template_key: str, current_user: User = Depends(get_current_user)
) -> TemplatePayload:
    require_permission(current_user.role, "note:create")
    try:
        template = get_template(template_key)
    except KeyError:
        raise HTTPException(status_code=404, detail="Template not found")
    return TemplatePayload(**template)


@app.post("/appointments/{appointment_id}/complete", response_model=AppointmentCompletionResponse)
def complete_appointment(
    appointment_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> AppointmentCompletionResponse:
    require_permission(current_user.role, "appointment:complete")

    appointment = db.get(Appointment, appointment_id)
    if not appointment:
        raise HTTPException(status_code=404, detail="Appointment not found")

    tasks = complete_appointment_and_queue_follow_up(db, appointment)
    write_audit_log(
        db,
        current_user.id,
        "appointment.completed",
        "appointment",
        str(appointment.id),
        f"generated_tasks={[task.task_type for task in tasks]}",
    )
    db.commit()

    return AppointmentCompletionResponse(
        appointment_id=appointment.id,
        status=appointment.status,
        generated_task_types=[task.task_type for task in tasks],
    )


@app.get("/tasks/queue", response_model=list[TaskQueueItem])
def get_role_queue(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> list[TaskQueueItem]:
    require_permission(current_user.role, "task:view")

    tasks = (
        db.query(Task)
        .filter(Task.assignee_role == current_user.role, Task.is_complete.is_(False))
        .order_by(Task.created_at.asc())
        .all()
    )
    return [
        TaskQueueItem(
            id=task.id,
            task_type=task.task_type,
            patient_id=task.patient_id,
            assignee_role=task.assignee_role,
            description=task.description,
            is_complete=task.is_complete,
        )
        for task in tasks
    ]

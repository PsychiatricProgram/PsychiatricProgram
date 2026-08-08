from datetime import datetime
from pydantic import BaseModel, EmailStr, Field

from .models import AppointmentStatus, IntakeStatus, NoteStatus, Role


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"


class UserCreate(BaseModel):
    email: EmailStr
    password: str = Field(min_length=10)
    role: Role = Role.PATIENT
    invite_token: str | None = None


class UserLogin(BaseModel):
    email: EmailStr
    password: str


class StaffInviteCreate(BaseModel):
    email: EmailStr
    role: Role


class StaffInviteResponse(BaseModel):
    invite_id: int
    token: str
    expires_at: datetime


class BookingRequest(BaseModel):
    legal_name: str
    email: EmailStr
    phone: str
    state_of_care: str = Field(min_length=2, max_length=2)
    service_line: str
    scheduled_start: datetime


class BookingResponse(BaseModel):
    patient_id: int
    appointment_id: int
    intake_id: int
    chart_id: int
    appointment_status: AppointmentStatus
    intake_status: IntakeStatus


class IntakeUpdateRequest(BaseModel):
    demographics_json: str | None = None
    psychiatric_history_json: str | None = None
    consent_signed: bool | None = None
    hipaa_acknowledged: bool | None = None
    status: IntakeStatus | None = None


class ClinicalNoteCreate(BaseModel):
    chart_id: int
    template_type: str
    content_json: str


class ClinicalNoteResponse(BaseModel):
    id: int
    chart_id: int
    template_type: str
    status: NoteStatus
    created_at: datetime


class ClinicalNoteTransition(BaseModel):
    status: NoteStatus


class ClinicalNoteStatusResponse(BaseModel):
    id: int
    status: NoteStatus
    signed_at: datetime | None
    locked_at: datetime | None


class TemplateListItem(BaseModel):
    template_key: str


class TemplatePayload(BaseModel):
    template_key: str
    sections: dict


class AppointmentCompletionResponse(BaseModel):
    appointment_id: int
    status: AppointmentStatus
    generated_task_types: list[str]


class TaskQueueItem(BaseModel):
    id: int
    task_type: str
    patient_id: int | None
    assignee_role: Role
    description: str
    is_complete: bool

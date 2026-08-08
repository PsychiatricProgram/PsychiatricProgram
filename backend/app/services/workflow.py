from __future__ import annotations

from sqlalchemy.orm import Session

from ..models import Appointment, AppointmentStatus, Role, Task


def complete_appointment_and_queue_follow_up(db: Session, appointment: Appointment) -> list[Task]:
    appointment.status = AppointmentStatus.COMPLETED

    tasks = [
        Task(
            task_type="post_visit_summary",
            patient_id=appointment.patient_id,
            assignee_role=Role.STAFF,
            description="Send post-visit instructions and verify follow-up appointment needs",
        ),
        Task(
            task_type="reassessment_forms",
            patient_id=appointment.patient_id,
            assignee_role=Role.PATIENT,
            description="Complete PHQ-9/GAD-7 and medication side effect check before next visit",
        ),
    ]
    db.add_all(tasks)
    return tasks

from datetime import UTC, datetime

from backend.app.models import Appointment, AppointmentStatus
from backend.app.services.clinical_templates import get_template, list_templates
from backend.app.services.workflow import complete_appointment_and_queue_follow_up


class FakeSession:
    def __init__(self) -> None:
        self.items = []

    def add_all(self, values):
        self.items.extend(values)


def test_template_catalog_contains_core_psychiatric_eval() -> None:
    catalog = list_templates()
    keys = {item["template_key"] for item in catalog}
    assert "comprehensive_psychiatric_evaluation" in keys


def test_get_template_returns_mse_section() -> None:
    template = get_template("comprehensive_psychiatric_evaluation")
    assert "mental_status_exam" in template["sections"]


def test_complete_appointment_generates_follow_up_tasks() -> None:
    db = FakeSession()
    appointment = Appointment(
        patient_id=1,
        service_line="Medication Management",
        scheduled_start=datetime.now(UTC),
        status=AppointmentStatus.BOOKED,
    )
    tasks = complete_appointment_and_queue_follow_up(db, appointment)

    assert appointment.status == AppointmentStatus.COMPLETED
    assert len(tasks) == 2
    assert len(db.items) == 2

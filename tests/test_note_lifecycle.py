import pytest
from fastapi import HTTPException

from backend.app.models import ClinicalNote, NoteStatus
from backend.app.services.notes import transition_note


def make_note(*, author_user_id: int = 7, status: NoteStatus = NoteStatus.DRAFT) -> ClinicalNote:
    return ClinicalNote(
        chart_id=1,
        author_user_id=author_user_id,
        template_type="medication_management_follow_up",
        content_json='{"assessment": "stable"}',
        status=status,
    )


def test_author_can_sign_draft_note() -> None:
    note = make_note()

    transition_note(note, NoteStatus.SIGNED, actor_user_id=7)

    assert note.status == NoteStatus.SIGNED
    assert note.signed_at is not None


def test_non_author_cannot_sign_note() -> None:
    note = make_note()

    with pytest.raises(HTTPException) as exc_info:
        transition_note(note, NoteStatus.SIGNED, actor_user_id=8)

    assert exc_info.value.status_code == 403
    assert note.status == NoteStatus.DRAFT


def test_signed_note_can_be_locked() -> None:
    note = make_note(status=NoteStatus.SIGNED)

    transition_note(note, NoteStatus.LOCKED, actor_user_id=7)

    assert note.status == NoteStatus.LOCKED
    assert note.locked_at is not None


def test_locked_note_cannot_transition() -> None:
    note = make_note(status=NoteStatus.LOCKED)

    with pytest.raises(HTTPException) as exc_info:
        transition_note(note, NoteStatus.SIGNED, actor_user_id=7)

    assert exc_info.value.status_code == 409

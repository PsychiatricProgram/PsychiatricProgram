from datetime import UTC, datetime

from fastapi import HTTPException

from ..models import ClinicalNote, NoteStatus


def transition_note(note: ClinicalNote, target_status: NoteStatus, actor_user_id: int) -> None:
    if note.author_user_id != actor_user_id:
        raise HTTPException(status_code=403, detail="Only the note author can change its status")
    if note.status == NoteStatus.LOCKED:
        raise HTTPException(status_code=409, detail="Locked notes are immutable")

    now = datetime.now(UTC)
    if note.status == NoteStatus.DRAFT and target_status == NoteStatus.SIGNED:
        note.status = NoteStatus.SIGNED
        note.signed_at = now
        return
    if note.status == NoteStatus.SIGNED and target_status == NoteStatus.LOCKED:
        note.status = NoteStatus.LOCKED
        note.locked_at = now
        return

    raise HTTPException(
        status_code=409,
        detail=f"Cannot transition note from {note.status.value} to {target_status.value}",
    )

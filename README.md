# Valley Vista Psychiatry — EHR & Practice Management Platform

This repository contains a production-oriented foundation for transforming Valley Vista Psychiatry into an integrated psychiatric EHR and practice management platform, inspired by IH EHR Master architecture patterns while preserving Valley Vista brand and public-site continuity.

## What is Included

- Deep audit and gap analysis (`docs/system-audit.md`)
- Prioritized implementation roadmap (`docs/implementation-roadmap.md`)
- Secure backend foundation with:
  - role-based access controls
  - audit logging hooks
  - booking → intake → chart shell automation pipeline
  - invitation-gated staff/provider/admin onboarding
  - psychiatry-specific intake and clinical note scaffolding
  - psychiatric note template library endpoints
  - appointment completion follow-up task automation

## Repository Structure

- `docs/system-audit.md` — current-state findings and risk review
- `docs/implementation-roadmap.md` — phased build plan and file-level execution map
- `backend/app/main.py` — API entrypoint and workflow endpoints
- `backend/app/models.py` — relational data model for scheduling, intake, charting, tasks, invites, and audit
- `backend/app/schemas.py` — request/response contracts
- `backend/app/security.py` — password/JWT primitives
- `backend/app/rbac.py` — role and permission policy checks
- `backend/app/config.py` — environment-driven settings
- `backend/app/db.py` — DB connection lifecycle

## Quick Start (backend)

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install fastapi uvicorn sqlalchemy pydantic pydantic-settings email-validator python-jose passlib[bcrypt] pytest
export VV_EHR_JWT_SECRET="replace-with-strong-secret"
uvicorn backend.app.main:app --reload
```

## Security Notes

- Set `VV_EHR_JWT_SECRET` in runtime environments.
- Do not use SQLite in production; use PostgreSQL via `VV_EHR_DATABASE_URL`.
- Staff/provider/admin registration is invite-token gated.

## Priority Next Step

Implement the React/TypeScript multi-portal frontend and wire it to these APIs while preserving Valley Vista public branding and navigation experience.


## API highlights

- `POST /admin/staff-invites` for invitation-based non-patient onboarding
- `GET /clinical-templates` and `GET /clinical-templates/{template_key}` for psychiatry template retrieval
- `POST /appointments/{appointment_id}/complete` for post-visit task automation
- `GET /tasks/queue` for role-aware task queue views
- `POST /clinical-notes/{note_id}/status` for author-controlled draft → signed → locked transitions

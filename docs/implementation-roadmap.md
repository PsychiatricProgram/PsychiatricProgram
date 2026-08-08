# Valley Vista Psychiatry — Prioritized Implementation Roadmap

## Architecture Direction

- **Frontend**: React + TypeScript (public website + role-scoped portals)
- **Backend**: FastAPI modular services (RBAC + workflow routing)
- **Data**: PostgreSQL relational model (SQLite fallback only for local dev)
- **Security**: JWT auth now, OAuth/OIDC + MFA extension path
- **Interoperability**: schema patterns aligned for future FHIR adapters

## Phase 0 (Completed in this commit): Foundation and Re-baseline

### Deliverables

- Added API service skeleton with psychiatry-focused data model.
- Added auth + RBAC gatekeeping utilities.
- Added booking automation endpoint to trigger intake and staff tasks.
- Added structured audit and roadmap docs.
- Added environment-driven configuration and DB lifecycle module for production deployment controls.
- Added invite-gated staff/provider/admin onboarding policy to reduce unauthorized account creation risk.
- Added baseline automated tests for token/RBAC guardrails.
- Added psychiatry-focused clinical template service and retrieval endpoints.
- Added appointment completion automation to queue post-visit staff/patient tasks.
- Added role-aware task queue endpoint for operational routing visibility.
- Added an irreversible clinical-note lifecycle (draft to signed to locked) with author enforcement and audit logging.

### Files Added/Changed

- `README.md`
- `docs/system-audit.md`
- `docs/implementation-roadmap.md`
- `backend/app/main.py`
- `backend/app/models.py`
- `backend/app/schemas.py`
- `backend/app/security.py`
- `backend/app/rbac.py`

## Phase 1: Preserve and Reconnect Public Website

### Goals

- Keep existing Valley Vista public IA and visual identity intact.
- Integrate booking widgets/forms to backend booking endpoint.

### Planned Modules

- `frontend/public/*`
- `frontend/shared/brand-tokens.ts`
- `frontend/public/booking/*`

## Phase 2: Identity, Access, and Portal Routing

### Goals

- Implement patient/provider/admin route protection.
- Add invitation-based onboarding for staff/provider roles.
- Introduce MFA-ready challenge flow and first-login reset.

### Planned Backend Additions

- `backend/app/services/invitations.py`
- `backend/app/services/mfa.py`
- `backend/app/services/session_policy.py`

## Phase 3: Booking → Intake → Chart Pipeline Completion

### Goals

- Complete intake packet engine and required-forms routing.
- Add intake completion scoring and provider pre-visit readiness indicator.

### Planned Backend Additions

- `backend/app/services/intake.py`
- `backend/app/services/questionnaires.py`
- `backend/app/services/notifications.py`

## Phase 4: Psychiatry EHR Core

### Goals

- Production-grade note templates and lifecycle (draft/signed/locked).
- Structured MSE, risk, diagnosis, medication management, and rating scales.

### Planned Backend Additions

- `backend/app/services/notes.py`
- `backend/app/services/scales.py`
- `backend/app/services/medications.py`

## Phase 5: Admin Operations and Financial Workflow

### Goals

- Staff dashboards for intake tracking, insurance verification, no-show recovery.
- Payment tracking and billing support queue.

### Planned Backend Additions

- `backend/app/services/billing.py`
- `backend/app/services/scheduling.py`
- `backend/app/services/staff_tasks.py`

## Phase 6: Security and Compliance Hardening

### Goals

- Expand audit logs with immutable chain options.
- File/document storage policy (virus scan, metadata, access trace).
- Formalized breach-safe error handling and SIEM hooks.

## Phase 7: Quality, Testing, and Observability

### Goals

- Unit + integration test suites, migration tooling, static checks, CI.
- Telemetry and SLO dashboards.

### Planned Tooling

- pytest, alembic, mypy, ruff, OpenTelemetry, structured logs

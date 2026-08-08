# Valley Vista Psychiatry Platform — Deep System Audit

## 1) Executive Summary

The current repository is **not a production web platform**. It is a single-file desktop prototype embedded inside `README.md` and does not satisfy requirements for Valley Vista Psychiatry public website preservation, secure portals, EHR-grade workflows, or compliance readiness.

## 2) Current Artifacts Identified

- Single file: `README.md`
- Contains Python Tkinter + SQLite sample code with direct DB access, no API boundary, no deployment structure, and hardcoded email placeholders.

## 3) What Exists

- Basic local data storage concept for:
  - patients
  - appointments
  - users
- Symptom trend plotting function
- Primitive password hashing helper
- Minimal GUI tabs for data entry and email sending

## 4) What Works (Prototype Scope)

- Table creation in local SQLite
- GUI rendering via Tkinter
- Basic insert into appointments
- Basic graph plotting from encoded symptom data

## 5) What is Broken / High-Risk

1. **No web architecture** (cannot support public website + portals).
2. **Encryption key lifecycle broken**: key regenerated each run, making previous encrypted data undecryptable.
3. **No RBAC enforcement** despite user roles table.
4. **No secure auth/session model** (desktop context only).
5. **Hardcoded email credentials placeholders** and non-production SMTP assumptions.
6. **No API layer**, no service separation, no environment-based configuration.
7. **No audit logs** (critical compliance gap).
8. **No protected route model** for patient/provider/admin boundaries.
9. **No charting model** for psychiatry-specific documentation.
10. **No intake/consent workflow**, no signing, no traceability.
11. **No file upload security controls**.
12. **No notification/task routing**.
13. **No billing/payment model**.
14. **No test harness, linting, or CI readiness**.

## 6) What is Incomplete

- Booking-to-intake-to-chart pipeline
- Clinical note states (draft/signed/locked)
- Medication/refill workflows
- Messaging threads with chart linkage
- Role-aware dashboards and queues
- Staff operations portal workflow entities

## 7) What Must Be Preserved

Because no Valley Vista-branded public website artifacts are present in repo, preservation actions are:

- Establish architecture that keeps public site isolated from portal operational UI.
- Define visual token strategy for future frontend implementation to preserve Valley Vista identity.

## 8) What Should Be Refactored or Replaced

- Replace embedded script-in-README pattern with modular application structure.
- Replace ad-hoc desktop GUI workflow with API-first multi-portal architecture.
- Replace direct local utility logic with service-layer automation and auditability.

## 9) What Must Be Added Immediately

- API backend with authenticated RBAC
- Relational schema for patient, appointment, intake, chart, tasks, messaging, documents, audit
- Booking automation engine
- Consent/intake status tracking
- Staff/provider queue routing
- Clinical note lifecycle states

## 10) Compliance & Security Risk Register (Initial)

- PHI disclosure risk via insecure credential handling
- Missing least-privilege authorization checks
- Missing access log and data change audit chain
- Missing durable encryption policy and secrets management
- Missing secure identity proofing for portal access

## 11) Performance / Reliability Concerns

- Local SQLite with no transaction management strategy for concurrent multi-user operations
- No retry/backoff or observability instrumentation
- No error boundary patterns for client/server

## 12) Conclusion

Current code is a proof-of-concept and cannot be incrementally patched into production EHR operation without foundational re-architecture. This repository has now been restructured with an API foundation and roadmap to execute a full psychiatric practice platform build-out.

## 13) Remediation Status After Backend Re-Baseline

Implemented in current backend foundation:

- Environment-driven settings and configurable secret/database values.
- Invite-gated onboarding for staff/provider/admin accounts.
- RBAC checks on privileged workflows.
- Audit log persistence for authentication and core clinical workflow events.

Still pending (next phases):

- Production PostgreSQL migrations and alembic chain
- Full MFA/TOTP and recovery controls
- Document storage encryption + malware scanning + retention policy
- Frontend role-routed portals and Valley Vista public-site integration

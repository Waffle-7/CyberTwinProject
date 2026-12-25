# The CyberTwin Privacy Ontology — Graduation Report Section

**Project:** CyberTwin — A Security-Centric Digital Twin for Smart Homes
**Module:** Privacy & Audit
**Author of this section:** Razan Faris Almalki
**Supervisor:** Dr. Shorouq Alansari
**Institution:** Umm Al-Qura University (UQU), Department of Cybersecurity

> This document is written to be inserted directly into the CyberTwin graduation
> report. It explains, end to end, the privacy ontology that was designed for
> the project: what it is, why it was needed, how it is structured, how it is
> implemented in code, and how it satisfies the Saudi Personal Data Protection
> Law (PDPL). Numbered sections and tables are intended to map onto the report's
> existing numbering scheme.

---

## 1. Introduction

CyberTwin is a digital twin of a smart home: a continuously updated virtual
model of the household's devices, sensors, and occupant activity, used to detect
intrusions and anomalies in real time. To do this it must process highly
personal information — camera frames, microphone clips, room-occupancy timing,
and behavioral routines of the people who live in the home.

Processing this kind of data is not only a technical problem; it is a legal and
ethical one. The Saudi Personal Data Protection Law (PDPL) requires any system
that processes personal data to declare *what* it collects, *why*, *on what
legal basis*, and *for how long* — and to be able to prove, on demand, that it
honored those declarations.

The **privacy ontology** is CyberTwin's answer to that requirement. An ontology,
in computer science, is a formal, shared vocabulary: a defined set of concepts,
the relationships between them, and the rules that constrain them. The privacy
ontology defines every privacy-relevant concept in CyberTwin — every kind of
data subject, every category of personal data, every reason the system processes
data, every legal justification, and every storage location — in one
authoritative place.

Crucially, the ontology is not merely documentation. It exists in two synchronized
forms:

1. A **human-readable specification** (`docs/privacy/ontology.md`) that the team
   and the supervisor can read and review.
2. A **machine-readable schema** (`schemas/privacy_ontology.json`) that the
   running software actually loads and acts upon.

Because the software consumes the same definitions the report describes, the
privacy behavior of CyberTwin is *guaranteed* to match what is documented. This
section explains that design in full.

---

## 2. Motivation: Why CyberTwin Needs an Ontology

Before the ontology existed, privacy decisions in a system like CyberTwin would
have been scattered: a consent label hard-coded in the user interface, a
retention period buried in a database migration, a legal basis mentioned only in
a comment. This scattering creates three concrete problems.

**2.1 Disclosure cannot be trusted.** PDPL Article 12 requires the controller to
disclose its processing to the data subject. If the user interface says "we keep
camera footage for 24 hours" but a background job actually keeps it for 30 days,
the disclosure is false — and there is no single place to catch the contradiction.

**2.2 Consent cannot be enforced.** A consent toggle in the interface is
meaningless unless the rest of the platform refuses to process a data stream
when the corresponding consent is missing. Enforcement requires every module —
the camera module, the telemetry module, the alerts module — to agree on what
"camera monitoring consent" *is*. Without a shared vocabulary, each module
invents its own string and the agreement silently breaks.

**2.3 Accountability cannot be demonstrated.** PDPL requires the controller to
produce, on request, a Record of Processing Activities (ROPA): a complete list
of every processing activity with its purpose, legal basis, data categories, and
retention. Maintained by hand, such a record drifts out of date the moment the
code changes.

The ontology solves all three by becoming the **single source of truth**. The
user interface, the backend enforcement layer, and the ROPA generator all read
from it. A change made in one place propagates everywhere; a contradiction
becomes impossible by construction.

---

## 3. Design Goals and Standards Alignment

The ontology was designed against three explicit goals and two external
standards.

**Design goals:**

- **Authoritative** — every privacy concept is defined exactly once.
- **Executable** — the definitions are loaded and enforced by running code, not
  just read by humans.
- **Auditable** — the definitions are versioned and can be replayed to explain
  any past privacy decision.

**Standards alignment:**

- **Saudi PDPL** — the ontology's legal bases, disclosure obligations, and
  forensic carve-out map directly onto PDPL Articles 5, 12, and 16. PDPL is the
  binding law for the project's Saudi deployment context.
- **W3C Data Privacy Vocabulary (DPV) v2.0** — an international standard
  vocabulary for expressing privacy concepts. The ontology's top-level concepts
  (Data Subject, Purpose, Legal Basis, Processing Category) deliberately reuse
  DPV's terminology so that CyberTwin's model is interoperable and recognizable
  to anyone familiar with the standard.

Aligning with DPV while grounding enforcement in PDPL means the ontology is both
internationally legible and locally compliant.

---

## 4. Structure of the Ontology

The ontology is organized into **seven families of concepts**. Together they
answer the questions "whose data, what data, why, on what authority, how
sensitive, for how long, and where." Each family is described below with its
defined members.

### 4.1 Data Subjects — *whose data*

A data subject is a natural person whose personal data the system processes.

| ID | Label | Description |
|---|---|---|
| `home_owner` | Home Owner | The account holder; may grant or revoke any non-essential consent. |
| `resident` | Resident | A cohabitant who lives in the home but may not own the account; their data falls under the owner's consent plus a household-notice obligation. |
| `visitor` | Visitor | A transient individual captured incidentally by sensors; processed under legitimate interest with strict 24-hour media retention. |
| `analyst` | Security Analyst | An internal investigator; their *access* to personal data is logged, but they are not themselves a data subject of household telemetry. |

*Table 4.1 — Data subjects recognized by the ontology.*

### 4.2 Data Categories — *what data*

A data category is a class of personal data with a uniform sensitivity level.

| ID | Label | Examples | Default Sensitivity Tier |
|---|---|---|---|
| `identifiers` | Identifiers | username, email, account ID | Tier 0 — Essential |
| `device_telemetry` | Device Telemetry | sensor readings, device status, RSSI | Tier 1 — Functional |
| `behavioral` | Behavioral Patterns | room-occupancy timing, routine fingerprints | Tier 2 — Sensitive |
| `media` | Media | camera frames, audio clips | Tier 2 — Sensitive |
| `biometric_adjacent` | Biometric-Adjacent | gait, voice timbre, body-pose data | Tier 2 — Sensitive |
| `forensic_evidence` | Forensic Evidence | signed event chains, incident snapshots | Tier 0 — Essential |
| `audit_metadata` | Audit Metadata | who-accessed-what records, consent change log | Tier 0 — Essential |

*Table 4.2 — Data categories. "Biometric-adjacent" is named deliberately: gait
and voice timbre are not formal biometric identifiers but carry comparable
privacy risk, so the ontology treats them as sensitive.*

### 4.3 Processing Purposes — *why the data is touched*

A processing purpose is a single, named reason the system processes data. The
purpose is the central concept of the ontology: every other family connects to
it. Nine purposes are defined.

| Purpose ID | Label | Data Categories Used | Tier | Default State | UI-Visible |
|---|---|---|---|---|---|
| `essential_services` | Essential Services | identifiers | Tier 0 | Required | Yes |
| `analytics` | Data Collection & Analytics | device_telemetry, behavioral | Tier 1 | On | Yes |
| `security_notifications` | Security Notifications | identifiers, device_telemetry | Tier 1 | On | Yes |
| `camera_monitoring` | Camera Recording & Monitoring | media, biometric_adjacent | Tier 2 | On | Yes |
| `third_party_sharing` | Third-Party Data Sharing | behavioral (anonymized) | Tier 3 | Off | Yes |
| `device_telemetry` | Device Telemetry Processing | device_telemetry | Tier 1 | On | No |
| `anomaly_detection` | Anomaly Detection | device_telemetry, behavioral | Tier 1 | On | No |
| `forensic_replay` | Forensic Replay & Investigation | media, behavioral, forensic_evidence | Tier 2 | Off | No |
| `incident_export` | Incident Export to Authorities | forensic_evidence | Tier 0 | Required | No |

*Table 4.3 — Processing purposes. The five UI-visible purposes appear as toggles
on the user's profile page. The four internal purposes are not shown to the user
but are still enforced by the backend and still appear in the ROPA, keeping the
audit trail complete.*

### 4.4 Legal Bases — *on what authority*

A legal basis is the PDPL-recognized justification for a processing activity.
Every purpose declares exactly one default legal basis.

| ID | Label | PDPL Reference | When CyberTwin Uses It |
|---|---|---|---|
| `consent` | Consent | Art. 5 — explicit consent | All Tier 1–3 purposes. |
| `contract` | Contract | Art. 5 — contractual necessity | Account provisioning and core service delivery. |
| `legal_obligation` | Legal Obligation | Art. 16 — security & forensics exemption | Forensic preservation and lawful disclosure to authorities. |
| `legitimate_interest` | Legitimate Interest | Art. 5 — balanced legitimate interest | Visitor data captured incidentally by perimeter sensors, balanced by a 24-hour retention limit. |

*Table 4.4 — Legal bases. The distinction matters for enforcement: a purpose on
the `legal_obligation` basis (incident export) is not gated by a user consent
toggle, because a user cannot legally withhold a lawful disclosure — but it is
still fully audited.*

### 4.5 Consent Tiers — *how sensitive, and how much friction*

Consent tiers control the user-experience friction of granting or revoking a
consent. They are a usability layer, not an authorization boundary: the grant
and revoke operations are identical at the API level regardless of tier.

| Tier | Label | Friction in UI | Default State |
|---|---|---|---|
| `tier0_essential` | Tier 0 — Essential | None — cannot be toggled | On (required) |
| `tier1_functional` | Tier 1 — Functional | Single password confirmation | On |
| `tier2_sensitive` | Tier 2 — Sensitive | Password plus a clear disclosure of what is recorded | On, but easy to reduce |
| `tier3_sharing` | Tier 3 — Sharing | Password plus an explicit opt-in statement | Off |

*Table 4.5 — Consent tiers. The tier escalates the friction in proportion to the
privacy risk, so the most sensitive choices demand the most deliberate action
from the user.*

### 4.6 Retention Periods — *for how long*

Retention defines the lifetime of data in a category before it is destroyed by
cryptographic shredding (erasing the decryption key so the ciphertext becomes
permanently unrecoverable).

| Data Category | Default Retention | Rationale |
|---|---|---|
| identifiers | Account lifetime + 30 days | Tombstoned after account deletion. |
| device_telemetry | 30 days raw / 365 days aggregated | Aggregation strips device-level identifiers. |
| behavioral | 90 days | Rolling window feeding the baseline model. |
| media | 24 hours (30 days if attached to an incident) | The 24-hour figure satisfies visitor processing under legitimate interest. |
| biometric_adjacent | 7 days | Models are retrained periodically; raw samples are not kept long-term. |
| forensic_evidence | 365 days minimum | Append-only; a legal hold extends this. |
| audit_metadata | 365 days | Required for PDPL accountability. |

*Table 4.6 — Retention defaults. A purpose may override the category default;
for example, `camera_monitoring` declares a one-day override, the strictest
value, which the system applies conservatively.*

### 4.7 Datastores — *where the data rests*

A datastore is a physical storage location with a defined encryption posture.
Mapping every purpose to a datastore is what allows the ROPA to be generated
automatically.

| ID | Label | Encryption Posture |
|---|---|---|
| `app_db` | Application DB (users, alerts) | AES-GCM at rest |
| `D1` | Forensic Logs | AES-GCM, hash-chained, append-only |
| `D2` | Baselines & History | AES-GCM at rest |
| `D3` | Registry / Policies / RBAC | AES-GCM at rest |
| `D4` | Privacy & Audit | AES-GCM at rest |
| `D5` | Event Cache | AES-GCM, ephemeral |
| `external` | Outbound (no resting copy) | TLS 1.3 in transit |

*Table 4.7 — Datastores. D1–D5 correspond to the datastores in the project's
Data Flow Diagram; the privacy module owns D4.*

---

## 5. The Conceptual Model: How the Families Connect

The seven families are not independent lists — they form a connected model. The
**processing purpose** is the hub. Reading the model for a single purpose
produces a complete, self-contained privacy statement:

```
                          ┌──────────────────┐
            whose data ───▶│   DATA SUBJECT   │
                          └──────────────────┘
                                   │ is about
                                   ▼
   why ───▶ ┌───────────────────────────────────────┐ ◀─── on what authority
            │           PROCESSING PURPOSE           │──────▶ LEGAL BASIS
            └───────────────────────────────────────┘
               │ uses          │ has tier      │ stored in
               ▼                ▼               ▼
        DATA CATEGORY      CONSENT TIER       DATASTORE
               │ has
               ▼
        RETENTION PERIOD
```

*Figure 5.1 — The conceptual model. Each purpose links to one or more data
categories, exactly one legal basis, one consent tier, and one datastore; each
data category carries a retention period.*

Worked example — the `camera_monitoring` purpose resolves to: *"For the purpose
of camera recording and monitoring, CyberTwin processes the **media** and
**biometric-adjacent** data of **home owners, residents, and visitors**, on the
legal basis of **consent**, at sensitivity **Tier 2**, storing it in datastore
**D5** under **AES-GCM** encryption for **24 hours**."* That entire sentence is
derived mechanically from the ontology — no human wrote it.

---

## 6. The Machine-Readable Representation

The ontology's executable form is `schemas/privacy_ontology.json`, a
JSON-Schema-validated document (Draft-07). It declares the seven families as
top-level objects and uses a `definitions` block to enforce the shape of every
entry — for instance, every purpose *must* declare a label, description, data
categories, tier, legal basis, default state, and datastore, or the file fails
validation.

The file is **versioned** (currently `1.0.0`). Every generated artifact records
the ontology version it was produced from, so any past privacy decision can be
explained against the exact vocabulary in force at the time. This is what makes
the ontology *auditable* rather than merely *documented*.

Keeping the vocabulary in JSON — rather than a heavyweight ontology language
such as OWL — was a deliberate engineering trade-off. CyberTwin needs the
vocabulary to be *loaded and enforced by application code on every request*; a
plain JSON document is parsed natively by both the Python backend and the
TypeScript frontend with zero additional dependencies, while still being
formally validated by its schema.

---

## 7. Integration: The Ontology as a Single Source of Truth

The ontology earns its value by being consumed, not shelved. Four parts of the
running system read from it.

**7.1 The consent user interface.** The `CONSENT_CATALOG` in the user profile
page is drawn directly from the ontology's purpose definitions. Each visible
purpose becomes a toggle showing its label, description, and tier. The user
sees, in plain language, exactly what the ontology declares.

**7.2 The backend enforcement layer.** A reusable dependency, `require_consent("<purpose>")`,
gates any sensitive endpoint. When a request reaches, for example, the camera
stream endpoint, the dependency checks whether the caller holds an active
consent for `camera_monitoring`; if not, the request is rejected with HTTP 403.
Because every module references the same purpose identifier defined in the
ontology, enforcement is consistent across the whole platform.

**7.3 The ROPA generator.** The service `ropa_service.py` loads the ontology and
iterates its purposes, joining each one with live statistics from the D4
datastore — how many consents are currently active for that purpose, how many
total, and how many data accesses have been logged against it. The result is a
complete Record of Processing Activities that is *generated*, never authored by
hand, and therefore cannot drift out of sync with the system's real behavior.
The generated ROPA stamps the ontology version and the PDPL articles it covers.

**7.4 The audit trail.** Every consent change, every personal-data read, and
every privileged action is recorded in the audit log in D4, tagged with the
ontology purpose it relates to. This is the evidentiary record behind the
project's accountability claims.

A single change to the ontology — say, adding a new processing purpose —
therefore propagates automatically to the consent UI, the enforcement layer, and
the ROPA, with no risk of the three falling out of agreement.

---

## 8. PDPL Compliance Mapping

The ontology is the mechanism by which CyberTwin meets its statutory privacy
obligations. The table below maps each obligation to the part of the design that
satisfies it.

| PDPL Obligation | How the Ontology Satisfies It |
|---|---|
| **Art. 5 — Lawful basis for processing** | Every purpose declares exactly one legal basis from the defined set, so no processing activity exists without a stated lawful basis. |
| **Art. 12 — Disclosure to the data subject** | The consent UI's catalog is sourced from the ontology, so what the user is told (purpose, description, tier, retention) is provably identical to what the system enforces. |
| **Art. 16 — Security & forensics exemption** | The `incident_export` purpose declares the `legal_obligation` basis; it bypasses the consent gate, as the law permits, but still produces a full audit and data-access record. |
| **Right to Withdraw consent** | Revoking a consent immediately halts downstream processing, because the `require_consent()` dependency re-checks consent on every request. |
| **Right to Access** | A user can retrieve their own personal-data access trail from the audit records in D4. |
| **Accountability** | The auto-generated ROPA, stamped with the ontology version, is the on-demand evidence that the controller processes data exactly as declared. |

*Table 8.1 — PDPL obligations mapped to ontology-backed mechanisms.*

---

## 9. Lifecycle of a Consent

To show the ontology operating end to end, the following traces a single consent
from first sign-in to expiry.

1. **First sign-in.** The interface requests the user's consents. With none yet
   recorded, it displays the ontology's defaults — essential always on; analytics,
   notifications, and camera on; third-party sharing off.
2. **The user makes a choice.** Toggling a purpose sends a grant or revoke
   request to the backend, each requiring a fresh password confirmation whose
   friction matches the purpose's consent tier.
3. **The server records it.** The privacy service writes the consent record and,
   in the same operation, writes a paired audit entry (`consent.grant` or
   `consent.revoke`) to D4.
4. **Downstream enforcement.** From that point, any purpose-gated endpoint
   consults `require_consent()`; a missing or revoked consent yields HTTP 403.
5. **Expiry and erasure.** A scheduled job revokes consents past their expiry and
   triggers cryptographic shredding of any data whose only justification was that
   consent — implementing the retention rules of Section 4.6.

At every step the behavior is governed by the ontology: the defaults, the
friction, the gating, and the retention all trace back to its definitions.

---

## 10. Extensibility

Adding a new processing capability to CyberTwin follows a fixed, five-step
procedure that keeps the documentation, the schema, the enforcement, and the UI
in lock-step:

1. Add the new purpose to `schemas/privacy_ontology.json`.
2. Record it in the specification (`docs/privacy/ontology.md`) with its category,
   tier, and default state.
3. Add its datastore and retention mapping.
4. Wrap the new endpoint with the `require_consent("<purpose>")` dependency.
5. If the purpose is user-visible, add it to the consent catalog in the UI.

Because all five reference the same identifier, the new capability is documented,
enforced, disclosed, and audited from the moment it is introduced.

---

## 11. Limitations and Future Work

The ontology in its current version (`1.0.0`) is deliberately scoped to the
project's needs, and the following limitations are acknowledged honestly:

- **JSON, not a formal ontology language.** The vocabulary is expressed in
  JSON Schema rather than OWL/RDF. This was the right trade-off for an
  application that must load the vocabulary on every request, but it means the
  ontology does not yet support automated semantic reasoning (e.g., inferring
  implied relationships). Migrating to DPV-in-RDF is a natural future step.
- **Single household scope.** The data-subject model assumes one household per
  account. Multi-tenant or shared-property scenarios would need an additional
  concept layer.
- **Retention enforcement depends on a scheduler.** Cryptographic shredding is
  correct by design but only runs as often as the scheduled job; a production
  deployment should monitor that job's health.
- **Consent tiers are UX-only.** Tiers shape friction, not authorization. A
  future version could let tiers also influence default expiry windows.

None of these affects the correctness of the current PDPL alignment; they mark
the path from a sound senior-project implementation toward a production system.

---

## 12. Summary

The CyberTwin privacy ontology is a formal, versioned vocabulary of seven
concept families — data subjects, data categories, processing purposes, legal
bases, consent tiers, retention periods, and datastores — connected through the
processing purpose as a central hub. It exists in a human-readable specification
and a machine-readable JSON schema that are kept synchronized by design.

Its defining property is that it is *executed, not just written*: the consent
user interface, the backend `require_consent()` enforcement layer, and the
automatically generated Record of Processing Activities all read from the same
definitions. This eliminates, by construction, the drift between what a system
*claims* about privacy and what it *does* — the single hardest problem in
demonstrating compliance.

By grounding its concepts in the W3C Data Privacy Vocabulary and its obligations
in PDPL Articles 5, 12, and 16, the ontology gives CyberTwin a privacy
foundation that is internationally legible, locally compliant, auditable, and
straightforward to extend. It is the structural reason CyberTwin can process the
sensitive data a smart-home digital twin requires while remaining accountable
for every byte of it.

---

### Appendix A — Reference Artifacts in the Repository

| Artifact | Path | Role |
|---|---|---|
| Ontology specification | `docs/privacy/ontology.md` | Authoritative human-readable definition. |
| Ontology schema | `schemas/privacy_ontology.json` | Machine-readable, version-stamped vocabulary. |
| ROPA generator | `infra/services/backend/app/services/ropa_service.py` | Loads the ontology; produces the PDPL accountability record. |
| Consent enforcement | `infra/services/backend/app/utils/privacy.py` | The `require_consent()` dependency and `audit_access()` helper. |
| Consent UI | `frontend/src/components/UserProfilePage.tsx` | Surfaces the ontology's purposes as user-facing toggles. |
| Privacy module overview | `docs/privacy/README.md` | API surface and integration guide for teammates. |

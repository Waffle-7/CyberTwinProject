# CyberTwin Privacy Ontology

**Owner:** Razan Faris Almalki
**Module:** Privacy & Audit (D4 datastore, DFD Process 1.8)
**Status:** v1.0 — referenced by `frontend/src/components/UserProfilePage.tsx`, the `/privacy/*` API, and the cross-cutting `audit_access()` helper.
**Aligned with:** Saudi PDPL (Personal Data Protection Law) Articles 12 & 16; W3C Data Privacy Vocabulary (DPV) v2.0 concepts (DataSubject, Purpose, LegalBasis, ProcessingCategory).

---

## 1. Why an ontology?

CyberTwin processes telemetry, video, biometric-adjacent behavioral patterns, and forensic evidence on behalf of household residents. To meet PDPL Article 12 we have to disclose, **per processing purpose**, what data is collected, why, on what legal basis, and for how long. The system also needs to enforce those disclosures at runtime — a consent toggle in the UI is meaningless unless the rest of the platform refuses to process a stream when consent is missing.

This ontology is the shared vocabulary that:

- Drives the consent UI labels (`UserProfilePage`).
- Backs the `purpose` and `tier` columns on `consent_records`.
- Powers the `require_consent("…")` dependency that other routes use to gate sensitive endpoints.
- Maps every processing activity to a datastore (D1–D5) so the Record of Processing Activities (ROPA) is generated automatically from system metadata rather than maintained by hand.

The machine-readable form of this vocabulary lives in [`schemas/privacy_ontology.json`](../../schemas/privacy_ontology.json).

---

## 2. Top-level concepts

| Concept | Definition | Example values |
|---|---|---|
| **Data Subject** | A natural person whose data is processed | Home Owner, Resident, Visitor, Analyst |
| **Data Category** | A class of personal data we collect | Identifiers, Telemetry, Behavioral, Media, Forensic Evidence |
| **Processing Purpose** | A reason we touch the data | Threat Detection, Camera Monitoring, Forensic Replay |
| **Legal Basis** | PDPL-recognized justification | Consent, Contract, Legal Obligation, Legitimate Interest |
| **Consent Tier** | UX bucket controlling friction & defaults | Tier 0 Essential → Tier 3 Sharing |
| **Retention Period** | How long the data lives before cryptographic shredding | 24h, 30d, 180d, 365d |
| **Datastore** | Where the data physically rests | D1 Forensic, D2 Baselines, D3 Registry/Policy, D4 Privacy/Audit, D5 Event Cache |

---

## 3. Data subjects

| ID | Label | Notes |
|---|---|---|
| `home_owner` | Home Owner | Account holder; can grant/revoke any non-essential consent |
| `resident` | Resident | Lives in the home, may not own the account; cohabitant data falls under the owner's consent + household-notice obligation |
| `visitor` | Visitor | Transient individual captured by sensors; processed under legitimate interest with strict retention (24h for media absent an incident) |
| `analyst` | Security Analyst | Internal user investigating incidents; their **own** access to personal data is logged but they are not themselves a data subject of the household telemetry |

---

## 4. Data categories

| ID | Label | Examples | Default tier |
|---|---|---|---|
| `identifiers` | Identifiers | username, email, account ID | tier0_essential |
| `device_telemetry` | Device Telemetry | sensor readings, status, RSSI | tier1_functional |
| `behavioral` | Behavioral Patterns | room-occupancy timing, routine fingerprints used by 1.2 Baseline Modeling | tier2_sensitive |
| `media` | Media | camera frames, audio clips | tier2_sensitive |
| `biometric_adjacent` | Biometric-Adjacent | gait, voice timbre, body-pose data used by Context-Aware HAR | tier2_sensitive |
| `forensic_evidence` | Forensic Evidence | signed event chains in D1 | tier0_essential (legal_obligation) |
| `audit_metadata` | Audit Metadata | who-touched-what records in D4 | tier0_essential (legal_obligation) |

---

## 5. Processing purposes

The five UI-visible purposes match the consent toggles on `UserProfilePage`. The remaining purposes are system-internal and exposed via `require_consent()` from other modules.

| Purpose ID | Label | Data categories used | Default tier | Default state |
|---|---|---|---|---|
| `essential_services` | Essential Services | identifiers | tier0_essential | always on (required) |
| `analytics` | Data Collection & Analytics | device_telemetry, behavioral | tier1_functional | on |
| `security_notifications` | Security Notifications | identifiers, device_telemetry | tier1_functional | on |
| `camera_monitoring` | Camera Recording & Monitoring | media, biometric_adjacent | tier2_sensitive | on |
| `third_party_sharing` | Third-Party Data Sharing | behavioral (anonymized) | tier3_sharing | off |
| `device_telemetry` | Device Telemetry Processing | device_telemetry | tier1_functional | on (implied) |
| `anomaly_detection` | Anomaly Detection | device_telemetry, behavioral | tier1_functional | on (implied) |
| `forensic_replay` | Forensic Replay & Investigation | media, behavioral, forensic_evidence | tier2_sensitive | analyst-gated |
| `incident_export` | Incident Export to Authorities | forensic_evidence | tier0_essential (legal_obligation) | always available, audited |

> **Note:** "implied" purposes are required for the digital twin to function; granting `essential_services` carries them. They are still recorded as separate consent records so the audit trail stays granular.

---

## 6. Legal bases (PDPL Article 5 / DPV mapping)

| ID | Label | When we use it |
|---|---|---|
| `consent` | Consent | All Tier 1–3 purposes |
| `contract` | Contract | Account provisioning, subscription billing |
| `legal_obligation` | Legal Obligation | Forensic preservation + lawful disclosure under PDPL Art. 16 exemptions |
| `legitimate_interest` | Legitimate Interest | Visitor data captured incidentally by perimeter sensors; balanced by 24h retention |

---

## 7. Consent tiers

Tiers control UX friction and default state. Grant/revoke flows are identical at the API level — tiers are a UI affordance, not an authorization boundary.

| Tier | Friction | Default | Use |
|---|---|---|---|
| `tier0_essential` | Cannot be toggled in UI | on | Auth, device control, emergency response, legal-obligation processing |
| `tier1_functional` | Single password confirmation | on | Telemetry processing, alert delivery |
| `tier2_sensitive` | Password + clear description of what's being recorded | on but easy to reduce | Cameras, behavioral baseline, biometric-adjacent |
| `tier3_sharing` | Password + explicit opt-in copy | off | Anonymized data shared outside the household |

---

## 8. Retention

Retention is enforced by a scheduled job that calls `cryptographic_shred()` on D1/D5 entries past their TTL. Defaults below; can be overridden per scope in `consent_record.scope_json.retention_days`.

| Data category | Default retention | Notes |
|---|---|---|
| identifiers | account lifetime + 30 days | tombstoned on account deletion |
| device_telemetry | 30 days raw, 365 days aggregated | aggregation strips device-level identifiers |
| behavioral | 90 days | feeds D2 baselines; rolling window |
| media | 24 hours absent an alert; 30 days if attached to an incident | the 24h figure satisfies visitor processing under legitimate interest |
| biometric_adjacent | 7 days | retrained periodically; raw samples not kept long-term |
| forensic_evidence | 365 days minimum (legal hold extends) | append-only, integrity-checked |
| audit_metadata | 365 days | required for PDPL accountability |

---

## 9. Datastore mapping (ROPA spine)

This is the table the ROPA generator iterates to produce the audit document. Every row links a processing purpose to its physical storage and retention.

| Purpose | Data category | Datastore | Encryption | Retention |
|---|---|---|---|---|
| essential_services | identifiers | App DB (users) | AES-GCM at rest | account lifetime |
| analytics | device_telemetry, behavioral | D2 Baselines | AES-GCM | 90 days |
| security_notifications | identifiers, device_telemetry | App DB (alerts) | AES-GCM | 30 days |
| camera_monitoring | media, biometric_adjacent | Edge cache → D5 → optional D1 on alert | AES-GCM, local-first | 24h / 30d on incident |
| third_party_sharing | behavioral (anonymized) | Outbound only, no resting copy | TLS 1.3 | n/a |
| device_telemetry | device_telemetry | D2 Baselines | AES-GCM | 30 days |
| anomaly_detection | device_telemetry, behavioral | D2 + D5 staging | AES-GCM | 30 / 7 days |
| forensic_replay | media, behavioral, forensic_evidence | D1 | AES-GCM, hash-chained | 365 days |
| incident_export | forensic_evidence | D1 → outbound signed bundle | AES-GCM + bundle signature | per legal request |

---

## 10. PDPL alignment

| PDPL clause | How CyberTwin satisfies it |
|---|---|
| **Art. 12 — Privacy Policy disclosure** | The static `CONSENT_CATALOG` in `UserProfilePage.tsx` is sourced from this ontology. Each toggle exposes title, description, tier, and (via tooltip) data categories + retention. |
| **Art. 16 — Security & Forensics exemption** | `incident_export` purpose uses `legal_obligation` basis and bypasses the consent gate, but every export still produces an `audit_log` and a `data_access_log` row. |
| **Right to Withdraw** | `DELETE /privacy/consents/{id}` revokes a consent and writes a `consent.revoke` audit entry. Downstream processing immediately stops via the `require_consent()` dependency. |
| **Right to Access** | `GET /privacy/data-access?mine=true` returns the user's own access trail. |
| **Accountability** | Every consent change, every personal-data read, and every privileged action lands in `audit_log` (D4). |

---

## 11. Lifecycle of a consent

1. **First sign-in:** UI loads `GET /privacy/consents`. Empty result → UI shows defaults from this ontology (essential always-on, analytics/notifications/camera on, sharing off).
2. **User toggles:** UI calls `POST /privacy/consents` (grant) or `DELETE /privacy/consents/{id}` (revoke), each with a fresh password confirmation.
3. **Server side:** `privacy_service.upsert_consent()` writes the row, then `record_audit("consent.grant" | "consent.revoke")` lands a paired audit entry.
4. **Downstream enforcement:** When the telemetry router (or any other purpose-gated route) handles a request, it depends on `require_consent("camera_monitoring")` (or similar). Missing/revoked consent → HTTP 403.
5. **Retention expiry:** A scheduled job iterates `consent_records` past `expires_at` and runs `revoke_consent()` automatically, then triggers cryptographic shredding for any data category solely justified by that consent.

---

## 12. Extending the ontology

When adding a new processing purpose:

1. Append it to `schemas/privacy_ontology.json` under `purposes`.
2. Add a row to §5 above with category, tier, and default state.
3. Add a row to §9 with datastore + retention.
4. Wrap the new endpoint with `Depends(require_consent("<purpose>"))`.
5. If the purpose is user-visible, add an entry to `CONSENT_CATALOG` in `UserProfilePage.tsx`.

This keeps the doc, the schema, the API enforcement, and the UI in lock-step.

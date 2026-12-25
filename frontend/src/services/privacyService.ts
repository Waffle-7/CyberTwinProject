import apiClient from "./apiClient"

export type ConsentTier =
  | "tier0_essential"
  | "tier1_functional"
  | "tier2_sensitive"
  | "tier3_sharing"

export type LegalBasis =
  | "consent"
  | "contract"
  | "legal_obligation"
  | "legitimate_interest"

export interface ConsentResponse {
  id: number
  user_id: number
  purpose: string
  legal_basis: LegalBasis
  tier: ConsentTier
  scope_json?: Record<string, unknown> | null
  granted: boolean
  granted_at: string
  revoked_at?: string | null
  expires_at?: string | null
}

export interface ConsentCreate {
  purpose: string
  legal_basis?: LegalBasis
  tier?: ConsentTier
  scope_json?: Record<string, unknown> | null
  expires_at?: string | null
}

export interface ConsentUpdate {
  granted?: boolean
  scope_json?: Record<string, unknown> | null
  expires_at?: string | null
}

export interface PasswordConfirm {
  password: string
}

export interface DataAccessEntry {
  id: number
  user_id: number
  ts: string
  resource: string
  purpose: string
  outcome?: string | null
  metadata_json?: Record<string, unknown> | null
}

export interface AuditEntry {
  id: number
  user_id: number
  ts: string
  action: string
  target_type?: string | null
  target_id?: string | null
  metadata_json?: Record<string, unknown> | null
}

export const privacyService = {
  listConsents() {
    return apiClient.get<ConsentResponse[]>("/privacy/consents")
  },

  grantConsent(payload: ConsentCreate, password: string) {
    // FastAPI accepts both bodies as one JSON object when their fields don't collide.
    return apiClient.post<ConsentResponse>("/privacy/consents", {
      ...payload,
      password,
    })
  },

  updateConsent(consentId: number, payload: ConsentUpdate, password: string) {
    return apiClient.patch<ConsentResponse>(`/privacy/consents/${consentId}`, {
      ...payload,
      password,
    })
  },

  revokeConsent(consentId: number, password: string) {
    return apiClient.delete<ConsentResponse>(`/privacy/consents/${consentId}`, {
      data: { password },
    })
  },

  listDataAccess(params: { mine?: boolean; limit?: number } = {}) {
    return apiClient.get<DataAccessEntry[]>("/privacy/data-access", { params })
  },

  listAudit(params: { limit?: number; user_id?: number } = {}) {
    return apiClient.get<AuditEntry[]>("/privacy/audit", { params })
  },
}

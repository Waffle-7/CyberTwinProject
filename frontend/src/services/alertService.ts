import apiClient from "./apiClient"

export interface AlertCreate {
  device_id?: number | null
  type: string
  severity?: string
  message: string
  status?: string
  source?: string
}

export interface AlertResponse {
  id: number
  device_id?: number | null
  type: string
  severity: string
  message: string
  status: string
  source: string
  /** ISO timestamp from API; used for score recency. */
  created_at?: string | null
}

export const alertService = {
  create(payload: AlertCreate) {
    return apiClient.post<AlertResponse>("/alerts", payload)
  },

  getAll() {
    return apiClient.get<AlertResponse[]>("/alerts")
  },

  /** Admin only — removes all rows from `alerts` (demo reset). */
  deleteAll() {
    return apiClient.delete<void>("/alerts")
  },
}

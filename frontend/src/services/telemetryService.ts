import apiClient from "./apiClient"

export interface TelemetryCreate {
  device_id: number
  metric_type: string
  value: number
  unit?: string | null
}

export interface TelemetryResponse {
  id: number
  device_id: number
  metric_type: string
  value: number
  unit?: string | null
}

export const telemetryService = {
  create(payload: TelemetryCreate) {
    return apiClient.post<TelemetryResponse>("/telemetry", payload)
  },

  getByDevice(deviceId: number) {
    return apiClient.get<TelemetryResponse[]>(`/devices/${deviceId}/telemetry`)
  },
}

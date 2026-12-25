import apiClient from "./apiClient"

export type DemoResetSecurityResponse = {
  alerts_deleted: number
  devices_reset: number
  /** Backend paused the five Docker attack simulators via MQTT `/control OFF` after DB reset */
  mqtt_lab_pause?: boolean
}

export const demoService = {
  /** Clears all alerts and resets every device to healthy + not network-isolated (demo / first-run posture). */
  resetSecurityState() {
    return apiClient.post<DemoResetSecurityResponse>("/demo/reset-security-state")
  },
}

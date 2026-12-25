import { isAxiosError } from "axios"
import apiClient from "./apiClient"

export interface DeviceCreate {
  name: string
  type: string
  location?: string | null
  status?: string
  device_username?: string
  device_password?: string
  security_status?: string
  firmware_version?: string | null
  mac_address?: string | null
}

export interface DeviceResponse {
  id: number
  name: string
  type: string
  location?: string | null
  status: string
  device_username: string
  device_password: string
  security_status: string
  firmware_version?: string | null
  mac_address?: string | null
  /** True when stored firmware is behind the registry baseline for this device type */
  is_outdated?: boolean
  is_locked?: boolean
  is_network_isolated?: boolean
  /** Registry baseline for this device `type` (same source as `is_outdated`) */
  latest_firmware_version?: string | null
  /** ISO time — last row update (firmware, isolation, credentials, etc.) */
  updated_at?: string | null
}

export type PasswordStrengthScore = 0 | 1 | 2 | 3 | 4

export type PasswordStrength = {
  score: PasswordStrengthScore
  label: string
}

const STRENGTH_LABELS: Record<PasswordStrengthScore, string> = {
  0: "",
  1: "Weak",
  2: "Fair",
  3: "Good",
  4: "Strong",
}

/**
 * Four independent criteria → segments 1–4 (no overlapping caps).
 * Strong passwords that satisfy all four always fill every bar.
 */
export function scorePasswordStrength(password: string): PasswordStrength {
  if (!password) {
    return { score: 0, label: STRENGTH_LABELS[0] }
  }

  let bars = 0
  if (password.length >= 8) bars += 1
  if (password.length >= 12) bars += 1
  if (/[0-9]/.test(password)) bars += 1
  const hasMixedCase = /[a-z]/.test(password) && /[A-Z]/.test(password)
  const hasSymbol = /[^A-Za-z0-9\s]/.test(password)
  if (hasMixedCase || hasSymbol) bars += 1

  const score = Math.min(4, bars) as PasswordStrengthScore
  return { score, label: STRENGTH_LABELS[score] }
}

export type DeviceCredentialFormValues = {
  currentPassword: string
  newDeviceUsername: string
  newPassword: string
  confirmPassword: string
}

export type DeviceCredentialFieldKey = keyof DeviceCredentialFormValues

export type DeviceCredentialValidationResult =
  | { ok: true }
  | { ok: false; errors: Partial<Record<DeviceCredentialFieldKey, string>> }

const MIN_STRENGTH_SCORE: PasswordStrengthScore = 2

const USERNAME_PATTERN = /^[a-zA-Z0-9._-]+$/

/** Client-side checks before calling the API. */
export function validateDeviceCredentialForm(
  input: DeviceCredentialFormValues,
  options: { previousDeviceUsername: string },
): DeviceCredentialValidationResult {
  const errors: Partial<Record<DeviceCredentialFieldKey, string>> = {}

  if (!input.currentPassword.trim()) {
    errors.currentPassword = "Enter the current device password."
  }

  const prevU = options.previousDeviceUsername.trim()
  const newU = input.newDeviceUsername.trim()
  const usernameChanging = newU !== prevU
  const wantsPassword = input.newPassword.length > 0 || input.confirmPassword.length > 0

  if (!usernameChanging && !wantsPassword) {
    errors.newDeviceUsername = "Enter a new login name and/or a new password."
  }

  if (usernameChanging) {
    if (newU.length < 1) {
      errors.newDeviceUsername = "Login name cannot be empty."
    } else if (newU.length > 64) {
      errors.newDeviceUsername = "Login name must be at most 64 characters."
    } else if (!USERNAME_PATTERN.test(newU)) {
      errors.newDeviceUsername =
        "Use only letters, numbers, dots, underscores, or hyphens."
    }
  }

  if (wantsPassword) {
    if (input.newPassword.length < 8) {
      errors.newPassword = "New password must be at least 8 characters."
    } else {
      const { score } = scorePasswordStrength(input.newPassword)
      if (score < MIN_STRENGTH_SCORE) {
        errors.newPassword =
          "Use a stronger password — combine length with letters, numbers, and symbols."
      }
    }

    if (input.newPassword !== input.confirmPassword) {
      errors.confirmPassword = "Does not match the new password."
    }
  }

  if (Object.keys(errors).length > 0) {
    return { ok: false, errors }
  }
  return { ok: true }
}

export function buildDeviceCredentialPayload(
  input: DeviceCredentialFormValues,
  previousDeviceUsername: string,
): { currentPassword: string; newPassword?: string; newDeviceUsername?: string } {
  const newU = input.newDeviceUsername.trim()
  const prevU = previousDeviceUsername.trim()
  const usernameChanging = newU !== prevU
  const wantsPassword = input.newPassword.length > 0
  const out: { currentPassword: string; newPassword?: string; newDeviceUsername?: string } = {
    currentPassword: input.currentPassword,
  }
  if (usernameChanging) {
    out.newDeviceUsername = newU
  }
  if (wantsPassword) {
    out.newPassword = input.newPassword
  }
  return out
}

export function formatDeviceCredentialApiError(error: unknown): string {
  if (isAxiosError(error)) {
    const data = error.response?.data as { detail?: unknown } | undefined
    const detail = data?.detail
    if (typeof detail === "string") return detail
    if (Array.isArray(detail)) {
      return detail
        .map((item: { msg?: string }) => (typeof item?.msg === "string" ? item.msg : String(item)))
        .join(" ")
    }
    if (detail != null && typeof detail === "object" && "message" in detail) {
      return String((detail as { message: unknown }).message)
    }
    return error.message || "Could not update credentials."
  }
  if (error instanceof Error) return error.message
  return "Could not update credentials."
}

/** Guaranteed to satisfy typical strength validators (mixed case, digit, symbol, length ≥ 16). */
export function generateStrongPassword(): string {
  const lowers = "abcdefghijklmnopqrstuvwxyz"
  const uppers = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
  const digits = "0123456789"
  const symbols = "!@#$%^&*"
  const pick = (s: string) => s[Math.floor(Math.random() * s.length)]!
  const pool = lowers + uppers + digits + symbols
  const required = [pick(lowers), pick(uppers), pick(digits), pick(symbols)]
  const out: string[] = [...required]
  while (out.length < 16) {
    out.push(pool[Math.floor(Math.random() * pool.length)]!)
  }
  for (let i = out.length - 1; i > 0; i--) {
    const j = Math.floor(Math.random() * (i + 1))
    const a = out[i]
    const b = out[j]
    if (a !== undefined && b !== undefined) {
      out[i] = b
      out[j] = a
    }
  }
  return out.join("")
}

export async function updateDeviceCredentials(
  deviceId: number,
  payload: { currentPassword: string; newPassword?: string; newDeviceUsername?: string },
): Promise<DeviceResponse> {
  const body: Record<string, string> = {
    current_password: payload.currentPassword,
  }
  if (payload.newPassword != null && payload.newPassword !== '') {
    body.new_password = payload.newPassword
  }
  if (payload.newDeviceUsername != null && payload.newDeviceUsername !== '') {
    body.new_device_username = payload.newDeviceUsername
  }
  const { data } = await apiClient.patch<DeviceResponse>(`/devices/${deviceId}/credentials`, body)
  return data
}

export async function updateDeviceFirmware(deviceId: number): Promise<DeviceResponse> {
  const { data } = await apiClient.patch<DeviceResponse>(`/devices/${deviceId}/update-firmware`, {})
  return data
}

export async function toggleDeviceLock(deviceId: number): Promise<DeviceResponse> {
  const { data } = await apiClient.patch<DeviceResponse>(`/devices/${deviceId}/toggle-lock`, {})
  return data
}

export async function setDeviceNetworkIsolated(
  deviceId: number,
  isolated: boolean,
): Promise<DeviceResponse> {
  const { data } = await apiClient.patch<DeviceResponse>(`/devices/${deviceId}/network-isolate`, {
    isolated,
  })
  return data
}

export async function ackIncidentContainment(
  deviceId: number,
  notes?: string | null,
): Promise<DeviceResponse> {
  const { data } = await apiClient.post<DeviceResponse>(
    `/devices/${deviceId}/incident-containment-ack`,
    { notes: notes ?? null },
  )
  return data
}

export const deviceService = {
  create(payload: DeviceCreate) {
    return apiClient.post<DeviceResponse>("/devices", payload)
  },

  getAll() {
    return apiClient.get<DeviceResponse[]>("/devices")
  },

  getById(deviceId: number) {
    return apiClient.get<DeviceResponse>(`/devices/${deviceId}`)
  },

  async updateFirmware(deviceId: number): Promise<DeviceResponse> {
    const { data } = await apiClient.patch<DeviceResponse>(`/devices/${deviceId}/update-firmware`, {})
    return data
  },

  toggleLock(deviceId: number) {
    return apiClient.patch<DeviceResponse>(`/devices/${deviceId}/toggle-lock`, {})
  },

  setNetworkIsolated(deviceId: number, isolated: boolean) {
    return apiClient.patch<DeviceResponse>(`/devices/${deviceId}/network-isolate`, { isolated })
  },

  ackIncidentContainment(deviceId: number, notes?: string | null) {
    return apiClient.post<DeviceResponse>(`/devices/${deviceId}/incident-containment-ack`, {
      notes: notes ?? null,
    })
  },
}

import apiClient from "./apiClient"

export interface UserCreate {
  username: string
  email: string
  password: string
  role?: string
}

export interface UserResponse {
  id: number
  username: string
  email: string
  role: string
}

export interface LoginRequest {
  email: string
  password: string
}

export interface TokenResponse {
  access_token: string
  token_type: string
}

export interface LoginResponse {
  access_token?: string
  token_type?: string
  mfa_required?: boolean
  mfa_challenge?: string
}

export interface MfaEnrollResponse {
  secret: string
  otpauth_url: string
  qr_png_base64: string
}

export interface MfaStatusResponse {
  mfa_enabled: boolean
  backup_codes_remaining: number
}

export const authService = {
  register(payload: UserCreate) {
    return apiClient.post<UserResponse>("/auth/register", payload)
  },

  login(payload: LoginRequest) {
    return apiClient.post<LoginResponse>("/auth/login", payload)
  },

  me() {
    return apiClient.get<UserResponse>("/auth/me")
  },
}

export const mfaService = {
  status() {
    return apiClient.get<MfaStatusResponse>("/auth/mfa/status")
  },
  enroll() {
    return apiClient.post<MfaEnrollResponse>("/auth/mfa/enroll")
  },
  confirmEnroll(code: string) {
    return apiClient.post<{ backup_codes: string[] }>("/auth/mfa/enroll/confirm", { code })
  },
  disable(password: string) {
    return apiClient.post<{ mfa_enabled: boolean }>("/auth/mfa/disable", { password })
  },
  verifyChallenge(mfa_challenge: string, code: string) {
    return apiClient.post<TokenResponse>("/auth/mfa/verify", { mfa_challenge, code })
  },

  me() {
    return apiClient.get<UserResponse>("/auth/me")
  },
}

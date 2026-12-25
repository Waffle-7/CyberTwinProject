import apiClient from "./apiClient"
import type { UserResponse } from "./authService"

export type Role = "owner" | "admin" | "analyst" | "device"

export const HUMAN_ROLES = ["owner", "admin", "analyst"] as const satisfies readonly Role[]

export const adminService = {
  listUsers() {
    return apiClient.get<UserResponse[]>("/admin/users")
  },

  changeRole(userId: number, role: Role) {
    return apiClient.patch<UserResponse>(`/admin/users/${userId}/role`, { role })
  },
}

/** Decode the role claim out of the JWT in localStorage without verifying signature. */
export function currentRoleFromToken(): Role | null {
  const token = localStorage.getItem("access_token")
  if (!token) return null
  const parts = token.split(".")
  if (parts.length !== 3) return null
  try {
    const payload = JSON.parse(
      atob(parts[1].replace(/-/g, "+").replace(/_/g, "/"))
    ) as { role?: string }
    return (payload.role as Role) ?? null
  } catch {
    return null
  }
}

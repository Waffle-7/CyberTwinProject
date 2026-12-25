import axios, { AxiosHeaders, type InternalAxiosRequestConfig } from "axios"
import { toast } from "sonner"
import { API_BASE_URL } from "./apiBase"

const apiClient = axios.create({
  baseURL: API_BASE_URL,
  timeout: 45_000,
  headers: {
    "Content-Type": "application/json",
  },
})

/**
 * Attach `Authorization: Bearer <access_token>` from localStorage to every request.
 */
apiClient.interceptors.request.use((config: InternalAxiosRequestConfig) => {
  if (typeof window === "undefined") {
    return config
  }
  const token = localStorage.getItem("access_token")
  if (token) {
    const headers = AxiosHeaders.from(config.headers ?? {})
    headers.set("Authorization", `Bearer ${token}`)
    config.headers = headers
  }
  return config
})

/** Any 401 except login/register wipes the phantom session — App keeps you on dashboard if `access_token` exists even when JWT is expired */
apiClient.interceptors.response.use(
  (response) => response,
  (error: unknown) => {
    if (!axios.isAxiosError(error) || error.response?.status !== 401) {
      return Promise.reject(error)
    }
    if (typeof window === "undefined") {
      return Promise.reject(error)
    }
    const full = `${String(error.config?.baseURL ?? "")}${String(error.config?.url ?? "")}`
    if (/auth\/login|auth\/register/i.test(full)) {
      return Promise.reject(error)
    }
    window.localStorage.removeItem("access_token")
    toast.error("Session expired or invalid — sign in again.", {
      id: "cybertwin-session-invalid",
      duration: 6500,
    })
    window.dispatchEvent(new CustomEvent("cybertwin:session-expired"))
    return Promise.reject(error)
  },
)

export default apiClient

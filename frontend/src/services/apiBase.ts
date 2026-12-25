/**
 * Browser uses `/api/*` — Vite dev (:3000) proxies to FastAPI on 127.0.0.1:8000 (path `/api` → `/`).
 */
const RAW = typeof import.meta.env.VITE_API_BASE_URL === 'string'
  ? import.meta.env.VITE_API_BASE_URL.trim()
  : ''

/** Axios `baseURL` (often `/api`). */
export const API_BASE_URL = RAW.length > 0 ? RAW : '/api'

/** Human-readable endpoint for login error toasts (full URL when base is relative). */
export function apiReachabilityHint(): string {
  if (API_BASE_URL.startsWith('http')) return API_BASE_URL
  if (typeof window === 'undefined') return API_BASE_URL
  const p = API_BASE_URL.startsWith('/') ? API_BASE_URL : `/${API_BASE_URL}`
  return `${window.location.origin}${p}`
}

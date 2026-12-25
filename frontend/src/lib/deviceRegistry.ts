/**
 * Canonical API device.name values (whitelist) → UI labels and dashboard grouping.
 * Whitelist data lives in `./constants`.
 */
import {
  DEVICE_CATEGORY_BY_ID,
  DEVICE_DISPLAY_NAME_MAP,
  WHITELISTED_DEVICE_IDS,
  type WhitelistDeviceCategory,
} from './constants'

export { DEVICE_CATEGORY_BY_ID, DEVICE_DISPLAY_NAME_MAP, WHITELISTED_DEVICE_IDS, type WhitelistDeviceCategory }

export const WHITELIST_CATEGORY_ORDER: readonly WhitelistDeviceCategory[] = [
  'cameras',
  'sensors',
  'access',
  'climate',
  'living',
] as const

export const CATEGORY_LABEL: Record<WhitelistDeviceCategory, string> = {
  cameras: 'Cameras',
  sensors: 'Sensors',
  access: 'Access',
  climate: 'Climate',
  living: 'Living',
}

/** Category for whitelist canonical ids (`null` if unknown). */
export function whitelistDeviceCategory(canonicalId: string): WhitelistDeviceCategory | null {
  return DEVICE_CATEGORY_BY_ID[canonicalDeviceId(canonicalId)] ?? null
}

export function isWhitelistedDeviceId(canonicalId: string): boolean {
  return Object.prototype.hasOwnProperty.call(DEVICE_DISPLAY_NAME_MAP, canonicalDeviceId(canonicalId))
}

export function canonicalDeviceId(name: string | null | undefined): string {
  return String(name ?? '')
    .trim()
    .toLowerCase()
}

function humanizeDeviceId(raw: string): string {
  return raw
    .trim()
    .toLowerCase()
    .replace(/\.state/gi, '')
    .replace(/\./g, ' ')
    .replace(/_/g, ' ')
    .split(/\s+/)
    .filter(Boolean)
    .map((w) => w.charAt(0).toUpperCase() + w.slice(1))
    .join(' ')
}

/** Friendly label for UI (DB still stores canonical id in `name`). */
export function deviceDisplayName(apiName: string | null | undefined, fallback = 'N/A'): string {
  if (apiName == null || String(apiName).trim() === '') return fallback
  const id = canonicalDeviceId(apiName)
  return DEVICE_DISPLAY_NAME_MAP[id] ?? humanizeDeviceId(apiName)
}

export function isSecurityCameraId(canonicalId: string): boolean {
  return canonicalDeviceId(canonicalId).startsWith('camera.')
}

/** Smart deadbolts only (whitelist). Doorbell = cameras; panel = alarm — not listed under Smart Locks. */
export function isPhysicalDoorLockId(canonicalId: string): boolean {
  const id = canonicalDeviceId(canonicalId)
  return id === 'lock.main' || id === 'lock.garage'
}

const MOTION_STYLE_SENSOR_IDS = new Set([
  'sensor.motion',
  'sensor.glass',
  'sensor.smoke',
])

export function isMotionSensorSectionId(canonicalId: string): boolean {
  return MOTION_STYLE_SENSOR_IDS.has(canonicalDeviceId(canonicalId))
}

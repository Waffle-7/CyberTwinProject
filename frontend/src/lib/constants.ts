/**
 * Canonical API device.name values (whitelist) → UI labels.
 * Single source of truth for dashboard filtering and display names.
 *
 * Keep in sync with:
 * - `infra/whitelisted-device-ids.json` (bridge MQTT allowlist — same keys as this map)
 * - `infra/simulator.py`
 * - `infra/services/backend/app/services/device_service.py` (ALLOWED_DEVICE_IDS)
 */
export const DEVICE_DISPLAY_NAME_MAP: Record<string, string> = {
  'lock.main': 'Main Entrance Lock',
  'lock.garage': 'Garage Door Lock',
  'camera.outdoor1': 'Front Yard Camera',
  'camera.outdoor2': 'Side Yard Camera',
  'camera.outdoor3': 'Back Yard Camera',
  'camera.indoor': 'Indoor Camera',
  'sensor.motion': 'Motion Sensor',
  'sensor.glass': 'Glass Break Sensor',
  'sensor.smoke': 'Smoke Detector',
  'sensor.aqara': 'Aqara Climate Sensor',
  /** Floor-level climate nodes (paired Quick Stats + climate category). */
  'thermostat1': 'First Floor Thermostat',
  'thermostat2': 'Second Floor Thermostat',
  'doorbell': 'Video Doorbell',
  'panel': 'Security Panel',
  'vacuum': 'Robot Vacuum',
  'irrigation': 'Irrigation Controller',
  'humidifier': 'Humidifier',
  'tv': 'Living Room TV',
  'speaker': 'Smart Speaker',
  'speaker_air': 'AirPlay Speaker',
  'clock': 'Smart Clock',
}

/** Whitelist devices roll up into five dashboard category gauges (see `deviceRegistry`). */
export type WhitelistDeviceCategory = 'cameras' | 'sensors' | 'access' | 'climate' | 'living'

export const DEVICE_CATEGORY_BY_ID: Readonly<Record<string, WhitelistDeviceCategory>> = {
  'camera.outdoor1': 'cameras',
  'camera.outdoor2': 'cameras',
  'camera.outdoor3': 'cameras',
  'camera.indoor': 'cameras',
  'doorbell': 'cameras',
  'sensor.motion': 'sensors',
  'sensor.glass': 'sensors',
  'sensor.smoke': 'sensors',
  'lock.main': 'access',
  'lock.garage': 'access',
  'panel': 'access',
  'thermostat1': 'climate',
  'thermostat2': 'climate',
  'humidifier': 'climate',
  'sensor.aqara': 'climate',
  'vacuum': 'living',
  'irrigation': 'living',
  'tv': 'living',
  'speaker': 'living',
  'speaker_air': 'living',
  'clock': 'living',
}

export const WHITELISTED_DEVICE_IDS: readonly string[] = Object.keys(DEVICE_DISPLAY_NAME_MAP)

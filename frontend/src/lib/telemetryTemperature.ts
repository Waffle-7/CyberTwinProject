/** Indoor °C sanity band for MQTT attack payloads that coerce numeric state to 0. */
const PLAUSIBLE_C_MIN = 4
const PLAUSIBLE_C_MAX = 52

export type TelemetryRowLike = {
  id: number
  metric_type: string
  value: number
  unit?: string | null
}

function isTemperatureLikeMetric(m: TelemetryRowLike): boolean {
  const t = m.metric_type.toLowerCase()
  return t === 'temperature' || t.includes('thermostat')
}

/**
 * Thermostat MQTT sometimes records `metric_type === 'temperature'` with value **0** when payloads use
 * `status: Attack` (no real °C in the broker message). Prefer the newest **plausible** °C reading, then fall
 * back to the latest temperature-like row.
 */
export function pickThermostatDisplayCelsius(rows: TelemetryRowLike[]): number | null {
  const temps = rows.filter(isTemperatureLikeMetric)
  if (temps.length === 0) return null
  const newestFirst = [...temps].sort((a, b) => b.id - a.id)
  const plausible = newestFirst.find(
    (m) =>
      Number.isFinite(m.value) &&
      m.value >= PLAUSIBLE_C_MIN &&
      m.value <= PLAUSIBLE_C_MAX,
  )
  const picked = plausible ?? newestFirst[0]
  return picked != null && Number.isFinite(picked.value) ? Math.round(picked.value) : null
}

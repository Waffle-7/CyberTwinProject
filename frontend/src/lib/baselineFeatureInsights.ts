/**
 * Maps dashboard classification signals to AI-baseline-style feature wording
 * (flow / flag / timing features) aligned with Layer 1–2 anomaly copy.
 */
import type { WhitelistDeviceCategory } from './constants'
import { whitelistDeviceCategory } from './deviceRegistry'
import {
  type ClassificationAlertSlice,
  type ClassificationDeviceSnapshot,
  type DeviceClassification,
  type InsightReason,
  dashboardRecentEventEligible,
  gaugePenaltyBreakdown,
} from './securityClassification'

const FEATURES = [
  'ACK Flag Count',
  'Flow Duration',
  'Fwd IAT Total',
  'Backward IAT Total',
  'Flow IAT Min',
  'Packet Length Mean',
  'SYN Flag Count',
  'RST Flag Count',
  'Fwd Packets Total',
  'Backward Packets Total',
] as const

export type BaselineFeature = (typeof FEATURES)[number]

function hashPick(seed: string, mod: number): number {
  let h = 0
  for (let i = 0; i < seed.length; i++) h = (h * 31 + seed.charCodeAt(i)) >>> 0
  return h % mod
}

/** Tie-break varied feature when corpus is ambiguous. */
export function diversifiedFeature(primary: BaselineFeature, seed: string): BaselineFeature {
  const idx = FEATURES.indexOf(primary)
  if (idx < 0) return primary
  const alt = FEATURES[(idx + 3 + hashPick(seed, 5)) % FEATURES.length]
  return seed.length % 7 === 0 ? alt : primary
}

export function severityForBaseline(score: number): 'Low' | 'Medium' | 'High' | 'Critical' {
  if (score < 40) return 'Critical'
  if (score < 62) return 'High'
  if (score < 85) return 'Medium'
  return 'Low'
}

/** Category context when security posture or alerts lowered the gauge (omit for firmware-only dips). */
const CATEGORY_SECURITY_SYNOPSIS: Record<WhitelistDeviceCategory, string> = {
  cameras: 'Suspicious camera activity detected.',
  access: 'Unusual entry attempt or lock activity.',
  sensors: 'Unusual sensor readings detected.',
  climate: 'Unusual sensor readings detected.',
  living: 'This device is behaving differently than usual.',
}

const CATEGORY_HINT_TAIL = 'Check the security alerts below for more details.'

/**
 * Gauge tooltip — ties copy to actual penalty drivers (registry, open alerts, firmware, offline).
 * Plain language; distinguishes security vs maintenance when both apply.
 */
export function gaugeTooltipBaselineLine(
  device: ClassificationDeviceSnapshot,
  alerts: ClassificationAlertSlice[],
  cls: DeviceClassification,
): string | null {
  if (!Number.isFinite(cls.score) || cls.score >= 100 || device.id === '') return null

  const bd = gaugePenaltyBreakdown(device, alerts)
  if (!bd || bd.mergedTier === 0) return null

  const fw = device.firmwareStatus ?? 'updated'
  const cat = whitelistDeviceCategory(device.canonicalId)
  const synopsis = cat != null ? CATEGORY_SECURITY_SYNOPSIS[cat] : 'Something may look off with this device.'

  const showAlertsHint =
    bd.openAlertCount > 0 || dashboardRecentEventEligible(device) || bd.alertTier > 0

  /** Score dip attributable only to firmware row in registry — not posture or alert corpus. */
  const firmwareMaintenanceOnly =
    device.status === 'online' && bd.postureTier === 0 && bd.alertTier === 0 && bd.firmwareTier >= 1

  function attachHint(inner: string): string {
    if (!showAlertsHint) return inner
    const t = inner.replace(/\s+$/, '').replace(/\.\s*$/, '')
    return `${t}. ${CATEGORY_HINT_TAIL}`
  }

  function wrapRisk(body: string): string {
    const trimmed = body.replace(/^\s*Risk:\s*/i, '').trim()
    return attachHint(`Risk: ${trimmed}`)
  }

  if (firmwareMaintenanceOnly) {
    if (fw === 'outdated') {
      return wrapRisk(
        'Maintenance — Score reduced due to outdated software. Please update for better security.',
      )
    }
    if (fw === 'critical') {
      return wrapRisk(
        'Maintenance — Score reduced because this device needs an important security-related software update.',
      )
    }
  }

  const segs: string[] = []

  const severeSecurity = bd.postureTier >= 2 || bd.alertTier >= 2
  const moderateSecurity = bd.postureTier === 1 || bd.alertTier === 1

  let securityText = ''
  if (severeSecurity) {
    securityText = `Security risk — Potential security risk found. ${synopsis}`
  } else if (moderateSecurity) {
    securityText =
      bd.alertTier >= 1 && bd.postureTier === 0
        ? `Security risk — An open security alert is reducing this score.`
        : `Security risk — Something about this device’s security status lowered the score. ${synopsis}`
  } else if (bd.offlineOnlyPenalty) {
    securityText =
      'Security risk — This device looks offline or disconnected, which is why its score went down.'
  } else if (device.status === 'offline' && bd.mergedTier > 0 && bd.postureTier === 0 && bd.alertTier === 0) {
    securityText =
      'Security risk — This device looks offline or disconnected; that lowers its score.'
  }

  if (securityText) segs.push(securityText)

  if (bd.firmwareTier >= 1 && !firmwareMaintenanceOnly && fw !== 'updated') {
    const tail =
      fw === 'outdated'
        ? 'Score is also reduced because the software is out of date — please update when you can.'
        : 'Score is also reduced because this device requires a security-focused software update.'
    segs.push(`Maintenance — ${tail}`)
  }

  if (segs.length === 0) {
    return wrapRisk('This score reflects registry status or open alerts affecting this device.')
  }

  return wrapRisk(segs.join(' '))
}

function primaryReason(reasons: InsightReason[]): InsightReason | null {
  const skip = /^all clear$/i
  return reasons.find((r) => !skip.test(r.headline.trim())) ?? null
}

export function baselineFeatureFromReason(reason: InsightReason): BaselineFeature {
  const t = `${reason.headline} ${reason.detail}`.toLowerCase()
  if (/offline|baseline|telemetry|envelope|disconnect/i.test(t)) return 'Flow Duration'
  if (/credential|password|guess|brute|unauthor/i.test(t)) return 'ACK Flag Count'
  if (/dos|flood|denial|saturation|broker/i.test(t)) return 'Fwd IAT Total'
  if (/spoof|identity|imperson/i.test(t)) return 'Flow IAT Min'
  if (/firmware|exploit|cve|malware|botnet/i.test(t)) return 'Packet Length Mean'
  if (/intercept|eavesdropp|surveillance|listening/i.test(t)) return 'Backward IAT Total'
  if (/motion|glass|burst/i.test(t)) return 'Fwd Packets Total'
  if (/smoke|hazard|environmental/i.test(t)) return 'Backward IAT Total'
  if (/unlock|physical|access vector|locked/i.test(t)) return 'Backward Packets Total'
  if (/critical|vulnerable|registry|compromise/i.test(t)) return 'SYN Flag Count'
  if (/escalation|alert\b|severity|open high/i.test(t)) return 'ACK Flag Count'
  if (/advisory|drift|warning/i.test(t)) return 'Fwd IAT Total'
  return 'Flow Duration'
}

/**
 * One short line for gauge tooltips — plain language, no layer jargon.
 */
export function aiBaselineRiskLine(cls: DeviceClassification): string | null {
  if (cls.score >= 100) return null

  const r = primaryReason(cls.reasons)
  if (!r) {
    if (cls.score >= 94) return null
    const sev = severityForBaseline(cls.score)
    return `Risk: ${sev} — overall picture is a bit weaker than “all good” for this device.`
  }

  const sev = severityForBaseline(cls.score)
  const detail = r.detail.length > 90 ? `${r.detail.slice(0, 87)}…` : r.detail
  return `Risk: ${sev} — ${r.headline}. ${detail}`
}

/**
 * Dashboard security scoring + Layer 1 / Layer 2 insights derived from API state
 * (devices + alerts). Aligns with C2 anomaly (L1) → classification (L2) wording.
 *
 * **Executive vs incident vs feed:** registry/device posture is separate from alerts.
 * Alert logic is split into explicit stages so “secure posture fixes” do not widen noise
 * filters into attack suppression:
 * - {@link alertIsBenignPhysicalSecurityNotice} — labels broker unlock-style copy for derive/debug; open unlock alerts **do** affect executive posture
 * - {@link alertSuppressesExecutiveIncidentChannel} — duplicate telemetry / demo smoke channel
 * - {@link alertIsExecutiveIncident} — open row that drives hub + score + gauge incident bands
 * - {@link alertHideFromExecutiveRecentFeed} — Recent Events rail only (can diverge from score)
 */
import { canonicalDeviceId, isPhysicalDoorLockId } from './deviceRegistry'

export interface ClassificationAlertSlice {
  deviceId?: number | null
  canonicalDeviceId?: string | null
  type?: string | null
  severity?: string | null
  message?: string | null
  status?: string | null
  source?: string | null
}

export interface ClassificationDeviceSnapshot {
  id: string
  /** devices.id — used to join open alerts.device_id rows */
  numericDbId?: number | null
  canonicalId: string
  name: string
  status: 'online' | 'offline'
  securityStatus: string
  firmwareVersion?: string
  firmwareStatus?: 'updated' | 'outdated' | 'critical'
  locked?: boolean
}

export interface InsightReason {
  layer: 'L1' | 'L2'
  headline: string
  detail: string
}

export interface DeviceClassification {
  score: number
  layer1State: string
  layer2State: string
  reasons: InsightReason[]
}

function clampScore(n: number): number {
  return Math.max(0, Math.min(100, Math.round(n)))
}

/** Live dashboards join **explicit** open rows only — missing / blank status is never treated as open. */
export function classificationAlertRowIsOpen(a: ClassificationAlertSlice): boolean {
  return String(a.status ?? '').trim().toLowerCase() === 'open'
}

/**
 * Duplicate / policy rows from `telemetry_rule` mirror dashboard noise (same incident as MQTT bridge rows).
 */
export function isRoutineSensorTelemetryDashboardNoise(slice: ClassificationAlertSlice): boolean {
  const msg = String(slice.message ?? '').trim()
  const src = (slice.source ?? '').toLowerCase()
  const ty = (slice.type ?? '').toLowerCase()
  if (src === 'telemetry_rule' && ty === 'motion_detected' && /^motion detected from device/i.test(msg)) {
    return true
  }
  return false
}

/**
 * Executive posture demo tracks camera, doors, climate, perimeter motion — not MQTT smoke-binary toggles.
 * Smoke rows do not drive Smart Hub / score / gauge attack bands; Security History filters them for the attack lab demo.
 */
export function isSmokeDetectorExecutiveExcluded(slice: ClassificationAlertSlice): boolean {
  const ty = (slice.type ?? '').toLowerCase()
  if (ty === 'smoke') return true
  const raw = String(slice.message ?? '').trim()
  if (/^smoke sensor triggered:/i.test(raw)) return true
  if (raw.toLowerCase().startsWith('smoke sensor')) return true
  return false
}

/** Broker copy for unexpected unlock — used in {@link deriveAlertExecutivePresentation}; does **not** suppress incident posture. */
export function alertIsBenignPhysicalSecurityNotice(slice: ClassificationAlertSlice): boolean {
  return String(slice.message ?? '').trim().toLowerCase().startsWith('lock unlocked')
}

/**
 * Rows that must not pull executive posture toward incident (duplicate pipeline or out-of-scope demo channel).
 * Narrow by design — do not fold unrelated “noise” here without updating attack paths too.
 */
export function alertSuppressesExecutiveIncidentChannel(slice: ClassificationAlertSlice): boolean {
  return isRoutineSensorTelemetryDashboardNoise(slice) || isSmokeDetectorExecutiveExcluded(slice)
}

/** Same formula as Dashboard `computeDeviceHealthScore` — keep in sync deliberately. */
export function computeClassificationScore(d: ClassificationDeviceSnapshot): number {
  let score = 100
  if (d.status === 'offline') score -= 32
  const sec = d.securityStatus.toLowerCase()
  if (sec === 'critical' || sec === 'vulnerable') score -= 52
  else if (sec === 'alert') score -= 46
  else if (sec === 'warning') score -= 18
  if (isPhysicalDoorLockId(d.canonicalId) && d.locked === false) score -= 14
  if (d.firmwareStatus === 'critical') score -= 14
  else if (d.firmwareStatus === 'outdated') score -= 4
  return clampScore(score)
}

/** `Motion / activity:` entity token (infra/bridge.js) — excludes trailing punctuation. */
const ROUTINE_ACTIVITY_ENTITY_RE = /^Motion \/ activity:\s*(\S+)/i

/**
 * Recover canonical device id from incident-facing alert copy when `canonicalDeviceId`
 * join is missing. Resolves sensor.glass vs sensor.motion (and siblings) distinctly.
 */
export function incidentCanonicalHintFromMessage(message: string | null | undefined): string | null {
  const msg = String(message ?? '').trim()
  if (msg === '') return null

  const atk = /^Motion attack incident on\s+([^\s—]+)/i.exec(msg)
  if (atk) return canonicalDeviceId(atk[1].trim())

  const lower = msg.toLowerCase()

  const routine = ROUTINE_ACTIVITY_ENTITY_RE.exec(msg)
  if (routine?.[1]) return canonicalDeviceId(routine[1].trim())

  const md = /^Motion detected from device ['"]([^'"]+)['"]/i.exec(msg)
  if (md) return canonicalDeviceId(md[1].trim())

  /** Entity names embedded elsewhere (fallback). */
  if (/\bsensor\.glass\b/i.test(lower)) return canonicalDeviceId('sensor.glass')
  if (/\bsensor\.motion\b/i.test(lower)) return canonicalDeviceId('sensor.motion')

  return null
}

/** Recover canonical id from MQTT / telemetry wording when FK → `/devices.id` misses. */
export function canonicalHintFromAlertMessage(slice: ClassificationAlertSlice): string | null {
  return incidentCanonicalHintFromMessage(slice.message)
}

/** Canonical id for tying an open incident row to a device roster entry. */
export function canonicalDeviceKeyFromIncidentAlert(a: ClassificationAlertSlice): string {
  const d = canonicalDeviceId(a.canonicalDeviceId ?? '')
  if (d !== '') return d
  return incidentCanonicalHintFromMessage(a.message) ?? ''
}

function openAlertsForDevice(
  cid: string,
  numericDbId: number | undefined | null,
  alerts: ClassificationAlertSlice[],
): ClassificationAlertSlice[] {
  const c = canonicalDeviceId(cid)
  return alerts.filter((a) => {
    if (!classificationAlertRowIsOpen(a)) return false
    if (canonicalDeviceId(a.canonicalDeviceId ?? '') === c) return true
    if (numericDbId != null && a.deviceId === numericDbId) return true
    const hinted = canonicalHintFromAlertMessage(a)
    return hinted !== null && canonicalDeviceId(hinted) === c
  })
}

/** Fallback pattern for mixed-source incident copy when `type`/`source` alone are ambiguous. */
const ACTIVE_INCIDENT_ALERT_RE =
  /\b(sim_lock_dos)\b|\bdos\b|mqtt[^\w]?broker[^\w]?flood|denial[^\w]?(?:of[^\w]?service|pattern)|flood[^\w]?signature|\binject\b|sql[^\w]?inj|ransom|\bcryptominer\b|botnet|buffer[^\w]?overflow|backdoor|\b(sim_cam_spoof)\b|spoof(?:ing)?|command[^\w]?spoof|impersonat|identity[^\w]?theft|\bcredential-style\b|credential[^\w]?(?:style[^\w]?)?flood|unauthor(?:ized)?(?:_|\s)?access|brute|password[^\w]?guess|attempted_cred|malware|\bcve[\s-]?[0-9]|firmware[^\w]?\/[^\w]?exploitation|exploitation[^\w]?style|firmware[^\w]?exploit|\banomaly[^\w]?\/[^\w]?attack[^\w]?traffic|attack[^\w]?traffic|\beavesdropp(?:ing)?\b|intercept|listening[^\w]?mode/i

/**
 * Attack/incident semantics **ignoring** row open/closed — used for pattern checks on historical rows.
 * Order: suppressed demo channels → known bridge types (`security` includes physical unlock) → regex corpus.
 */
function alertIncidentSignalIgnoringOpenStatus(slice: ClassificationAlertSlice): boolean {
  if (alertSuppressesExecutiveIncidentChannel(slice)) return false
  const src = (slice.source ?? '').toLowerCase()
  const ty = (slice.type ?? '').toLowerCase()
  /** Bridge inserts simulator attacks as `security`; explicit branch avoids regex drift. */
  if (src === 'mqtt_bridge' && ty === 'security') return true
  if (src === 'mqtt_bridge' && ty === 'motion') return true
  if (src === 'telemetry_rule' && ty === 'motion_detected') return true
  const msg = (slice.message ?? '').trim()
  const corp = `${ty} ${msg} ${slice.severity ?? ''}`.toLowerCase()
  return ACTIVE_INCIDENT_ALERT_RE.test(corp)
}

/** Open alert that drives Smart Hub incident tone + executive score penalty + gauge incident palette. */
export function alertIsExecutiveIncident(slice: ClassificationAlertSlice): boolean {
  return classificationAlertRowIsOpen(slice) && alertIncidentSignalIgnoringOpenStatus(slice)
}

/**
 * Open alert rows that represent an **active attack / incident** (DoS, spoofing, brute force, etc.),
 * as opposed to **policy drift** (outdated firmware, advisory registry warning) which is scored separately.
 * Delegates to {@link alertIsExecutiveIncident}.
 */
export function classificationAlertShowsActiveIncident(a: ClassificationAlertSlice): boolean {
  return alertIsExecutiveIncident(a)
}

export type AlertExecutivePresentation = {
  rowOpen: boolean
  benignPhysicalNotice: boolean
  suppressedExecutiveChannel: boolean
  incidentSignalIgnoringStatus: boolean
  affectsExecutiveIncidentPosture: boolean
}

/** Inspect how a slice flows through executive stages — debugging / future SOC vs executive modes. */
export function deriveAlertExecutivePresentation(slice: ClassificationAlertSlice): AlertExecutivePresentation {
  const rowOpen = classificationAlertRowIsOpen(slice)
  const benignPhysicalNotice = alertIsBenignPhysicalSecurityNotice(slice)
  const suppressedExecutiveChannel = alertSuppressesExecutiveIncidentChannel(slice)
  const incidentSignalIgnoringStatus = alertIncidentSignalIgnoringOpenStatus(slice)
  return {
    rowOpen,
    benignPhysicalNotice,
    suppressedExecutiveChannel,
    incidentSignalIgnoringStatus,
    affectsExecutiveIncidentPosture: rowOpen && incidentSignalIgnoringStatus,
  }
}

/**
 * Recent Events executive rail — hides demo smoke channel + routine perimeter motion MQTT lines.
 * Separate from {@link alertIsExecutiveIncident} so score/posture can stay attack‑aligned without noisy rail.
 */
export function alertHideFromExecutiveRecentFeed(slice: ClassificationAlertSlice): boolean {
  if (isSmokeDetectorExecutiveExcluded(slice)) return true
  const src = (slice.source ?? '').toLowerCase()
  const ty = (slice.type ?? '').toLowerCase()
  if (src !== 'mqtt_bridge' || ty !== 'motion') return false
  const m = String(slice.message ?? '').trim().toLowerCase()
  if (m.includes('sensor.glass')) return false
  if (m.startsWith('motion / activity') && m.includes('sensor.motion')) return true
  if (m.startsWith('motion / activity')) return false
  return true
}

/**
 * Penalty applied to dashboard mean posture score when live incident rows stay open — pulls
 * “Secure” toward “Warning” while MQTT / telemetry incidents are unresolved.
 */
export function dashboardOpenIncidentScorePenalty(alerts: ClassificationAlertSlice[]): number {
  const open = alerts.filter((a) => alertIsExecutiveIncident(a))
  if (open.length === 0) return 0
  const keys = new Set<string>()
  for (const x of open) {
    const k = canonicalDeviceKeyFromIncidentAlert(x)
    keys.add(k !== '' ? k : `device_id:${x.deviceId ?? 'unknown'}`)
  }
  return Math.min(40, 8 + keys.size * 14)
}

/**
 * Same pattern test as {@link alertIsExecutiveIncident}, but ignores alert `status`
 * so closed rows still read as attack-class in history views.
 */
export function classificationAlertSuggestsActiveIncidentPattern(a: ClassificationAlertSlice): boolean {
  return alertIncidentSignalIgnoringOpenStatus(a)
}

/**
 * True when the device row still ties to at least one **open** MQTT / telemetry incident alert.
 * Used by Sensors gauges so resolved alerts drop penalties immediately.
 */
export function snapshotHasOpenActiveIncident(
  device: ClassificationDeviceSnapshot,
  alerts: ClassificationAlertSlice[],
): boolean {
  if (device.id === '') return false
  const rows = openAlertsForDevice(canonicalDeviceId(device.canonicalId), device.numericDbId ?? null, alerts)
  return rows.some(alertIsExecutiveIncident)
}

/** User-facing headline for simulator / MQTT security copy (infra/bridge.js). */
export function securityIncidentHeadline(rawMessage: string): string | null {
  const m = rawMessage
  const lower = m.toLowerCase()

  if (lower.startsWith('smoke sensor')) return 'Smoke alert'
  if (lower.startsWith('lock unlocked')) return 'Unexpected unlock'

  /**
   * Classify by attack payload first (`Motion attack incident on … — eavesdropping — …` etc.)
   * so the UI shows the simulator `attack_type`, not a generic motion label.
   */
  if (
    lower.includes('sim_lock_dos') ||
    lower.includes('mqtt broker flood') ||
    lower.includes('denial pattern')
  ) {
    return 'DoS attack'
  }
  if (
    lower.includes('sim_cam_spoof') ||
    lower.includes('command spoofing') ||
    /\bspoofing\b/i.test(m)
  ) {
    return 'Spoof attack'
  }
  if (lower.includes('credential-style flood') || lower.includes('unauthorized access pattern')) {
    return 'Unauthorized access attack'
  }
  if (
    /\beavesdropp(?:ing)?\b/i.test(m) ||
    /\bpassive\s+long[^\w]?session\b/i.test(lower) ||
    /\blistening_mode\b/.test(lower) ||
    /\beavesdropp[^\w]?profile\b/.test(lower) ||
    /\bsniff(?:ing)?\b/i.test(lower) ||
    /passive[^\n]{0,48}listening/i.test(lower)
  ) {
    return 'Eavesdropping attack'
  }
  if (lower.includes('exploitation-style traffic') || lower.includes('firmware / exploitation')) {
    return 'Firmware exploit attack'
  }
  if (lower.includes('anomaly / attack traffic')) {
    return 'Traffic anomaly attack'
  }

  if (
    lower.startsWith('motion / activity') ||
    lower.includes('motion detected') ||
    lower.startsWith('motion attack incident')
  ) {
    if (/\bsensor\.glass\b/i.test(m)) return 'Glass break detection'
    if (/\bsensor\.motion\b/i.test(m)) return 'Motion sensor attack'
    return 'Motion sensor attack'
  }

  return null
}

/** True if any registered device in this category has an open active-incident alert (scoped join). */
export function categoryHasActiveIncidentAttack(
  snapshots: ClassificationDeviceSnapshot[],
  alerts: ClassificationAlertSlice[],
): boolean {
  const inCategory = new Set(
    snapshots
      .filter((s) => !isGaugePlaceholderDevice(s))
      .map((s) => canonicalDeviceId(s.canonicalId)),
  )
  for (const s of snapshots) {
    if (isGaugePlaceholderDevice(s)) continue
    const cid = canonicalDeviceId(s.canonicalId)
    const open = openAlertsForDevice(cid, s.numericDbId ?? null, alerts)
    if (open.some(classificationAlertShowsActiveIncident)) return true
  }
  for (const a of alerts) {
    if (!classificationAlertRowIsOpen(a)) continue
    if (!classificationAlertShowsActiveIncident(a)) continue
    const direct = canonicalDeviceId(a.canonicalDeviceId ?? '')
    const hinted = canonicalHintFromAlertMessage(a)
    const k = canonicalDeviceId((direct !== '' ? direct : hinted) ?? '')
    if (k !== '' && inCategory.has(k)) return true
  }
  return false
}

/** 0 nominal (no weighted penalty), 1 warning band, 2 critical band — unified from alerts + registry + firmware posture. */
export type GaugeCombiningTier = 0 | 1 | 2

const GAUGE_CRITICAL_PENALTY = 15
const GAUGE_WARNING_PENALTY = 8

/** DoS/flood/injection‑class + exploit / brute correlations (MQTT bridge `sim_*` types included). Smoke is excluded from executive posture separately. */
const GAUGE_CRITICAL_CORPUS =
  /\b(sim_lock_dos)\b|\bdos\b|mqtt[^\w]?flood|\bflood[^\w]?signature\b|denial[^\w]?of[^\w]?service|injection|\binject\b|sql[^\w]?inj|unauthor(?:ized)?(?:_|\s)?access|\bcredential\b|password[^\w]?guess|attempted_cred|malware|\bcve[\s-]?[0-9]|firmware[^\w]?exploit|botnet|buffer[^\w]?overflow|cryptominer|backdoor/i

/** Spoof / impersonation‑class + simulator passive‑surveillance labels. */
const GAUGE_WARNING_CORPUS =
  /\b(sim_cam_spoof)\b|spoof(?:ing)?|impersonat|identity|theft|\beavesdropp(?:ing)?\b|\blistening[^\w]?mode|\bintercept\b|protocol[^\w]?anomaly\b/i

function tierFromOpenAlertsForGauge(openAlerts: ClassificationAlertSlice[]): GaugeCombiningTier {
  let worst: GaugeCombiningTier = 0
  for (const a of openAlerts) {
    if (alertSuppressesExecutiveIncidentChannel(a)) continue
    const src = (a.source ?? '').toLowerCase()
    const ty = (a.type ?? '').toLowerCase()
    if (classificationAlertShowsActiveIncident(a) && src === 'telemetry_rule' && ty === 'motion_detected') {
      worst = Math.max(worst, 2)
      continue
    }
    if (classificationAlertShowsActiveIncident(a) && src === 'mqtt_bridge' && ty === 'motion') {
      const msg = String(a.message ?? '').trim()
      const lower = msg.toLowerCase()
      if (/^motion \/ activity:/i.test(msg)) {
        worst = Math.max(worst, (/\bsensor\.glass\b/i.test(lower) ? 1 : 2) as GaugeCombiningTier)
        continue
      }
    }
    const corp = `${a.type ?? ''} ${a.message ?? ''} ${a.severity ?? ''}`.toLowerCase()
    let tier: GaugeCombiningTier = 0
    if (GAUGE_CRITICAL_CORPUS.test(corp)) tier = 2
    else if (GAUGE_WARNING_CORPUS.test(corp)) tier = 1
    else {
      const sev = (a.severity ?? '').toLowerCase()
      if (sev === 'critical') tier = 2
      else if (sev === 'high' || sev === 'alert') tier = 1
      else if (sev === 'medium' || sev === 'warning') tier = 1
    }
    if (tier > worst) worst = tier
  }
  return worst
}

function postureTierFromDevice(device: ClassificationDeviceSnapshot): GaugeCombiningTier {
  const sec = device.securityStatus.toLowerCase()
  if (sec === 'critical' || sec === 'vulnerable') return 2
  if (sec === 'alert' || sec === 'warning') return 1
  return 0
}

function firmwarePostureTier(device: ClassificationDeviceSnapshot): GaugeCombiningTier {
  if (device.firmwareStatus === 'critical') return 2
  if (device.firmwareStatus === 'outdated') return 1
  return 0
}

/** Synthetic roster slot (device not returned by API yet) — no MQTT baseline; skip penalties for category math. */
function isGaugePlaceholderDevice(device: ClassificationDeviceSnapshot): boolean {
  return device.id === ''
}

/**
 * Combined worst posture tier for weighted gauge penalties (per registered device).
 * Critical > Warning > nominal — one bucket per device (not per alert row).
 */
function mergedGaugePenaltyTier(
  device: ClassificationDeviceSnapshot,
  alerts: ClassificationAlertSlice[],
): GaugeCombiningTier {
  if (isGaugePlaceholderDevice(device)) return 0

  const cid = canonicalDeviceId(device.canonicalId)
  const open = openAlertsForDevice(cid, device.numericDbId ?? null, alerts)
  let worst = Math.max(
    postureTierFromDevice(device),
    tierFromOpenAlertsForGauge(open),
    firmwarePostureTier(device),
  ) as GaugeCombiningTier

  if (worst <= 1 && device.status === 'offline') worst = Math.max(worst, 1) as GaugeCombiningTier

  return worst
}

/** Mirrors Dashboard `deviceIssueEventType` — device appears on Recent Events rail from posture/firmware (not nominal filler). */
export function dashboardRecentEventEligible(device: ClassificationDeviceSnapshot): boolean {
  if (isGaugePlaceholderDevice(device)) return false
  const s = device.securityStatus.toLowerCase()
  const fw = device.firmwareStatus
  if (s === 'critical' || s === 'vulnerable' || s === 'alert' || fw === 'critical') return true
  if (s === 'warning' || fw === 'outdated') return true
  return false
}

/** Per-factor gauge tiers (merged score uses `Math.max(posture, alert, firmware)` + offline uplift). */
export interface GaugePenaltyBreakdown {
  mergedTier: GaugeCombiningTier
  postureTier: GaugeCombiningTier
  alertTier: GaugeCombiningTier
  firmwareTier: GaugeCombiningTier
  openAlertCount: number
  /** Offline forced at least warning tier with no posture/alert/firmware contribution. */
  offlineOnlyPenalty: boolean
}

export function gaugePenaltyBreakdown(
  device: ClassificationDeviceSnapshot,
  alerts: ClassificationAlertSlice[],
): GaugePenaltyBreakdown | null {
  if (isGaugePlaceholderDevice(device)) return null
  const cid = canonicalDeviceId(device.canonicalId)
  const open = openAlertsForDevice(cid, device.numericDbId ?? null, alerts)
  const posture = postureTierFromDevice(device)
  const alertTier = tierFromOpenAlertsForGauge(open)
  const fw = firmwarePostureTier(device)
  const merged = mergedGaugePenaltyTier(device, alerts)
  const maxSansOffline = Math.max(posture, alertTier, fw) as GaugeCombiningTier
  const offlineOnlyPenalty =
    device.status === 'offline' && merged > 0 && maxSansOffline === 0
  return {
    mergedTier: merged,
    postureTier: posture,
    alertTier,
    firmwareTier: fw,
    openAlertCount: open.length,
    offlineOnlyPenalty,
  }
}

/** Points subtracted from 100 when this tier applies to one device — critical vs warning; only one tier per device (worst). */
function penaltyPointsForGaugeTier(t: GaugeCombiningTier): number {
  if (t >= 2) return GAUGE_CRITICAL_PENALTY
  if (t === 1) return GAUGE_WARNING_PENALTY
  return 0
}

export function gaugePenaltyPointsForDevice(
  device: ClassificationDeviceSnapshot,
  alerts: ClassificationAlertSlice[],
): number {
  return penaltyPointsForGaugeTier(mergedGaugePenaltyTier(device, alerts))
}

/**
 * Registry gauge score from DB posture (`security_status`, `firmware_status`, online/offline) plus open alerts.
 * Placeholder snapshots (no API row) return **NaN** — never use as a real percentage.
 */
export function classifyDeviceGaugeScore(
  device: ClassificationDeviceSnapshot,
  alerts: ClassificationAlertSlice[],
): number {
  if (isGaugePlaceholderDevice(device)) return Number.NaN
  return clampScore(100 - gaugePenaltyPointsForDevice(device, alerts))
}

/**
 * Category gauge: mean of `classifyDeviceGaugeScore` over devices that exist in the registry (API row).
 * **null** when no device in the category has DB posture data — UI should show an unavailable state, not 100%.
 */
export function aggregateCategoryGaugeScore(
  snapshots: ClassificationDeviceSnapshot[],
  alerts: ClassificationAlertSlice[],
): number | null {
  const registered = snapshots.filter((s) => !isGaugePlaceholderDevice(s))
  if (registered.length === 0) return null
  let sum = 0
  for (const s of registered) {
    sum += classifyDeviceGaugeScore(s, alerts)
  }
  return clampScore(sum / registered.length)
}

/**
 * Layer-2 narratives derived from MQTT/alert text. Keep aligned with simulator
 * `attack_type` values we rotate in the attacks compose profile (dos + spoofing;
 * random therm alternates only those from ATTACK_MODES_RANDOM_POOL in simulator.py).
 */
const ATTACK_HINTS: readonly { re: RegExp; headline: string; detail: string }[] = [
  {
    re: /\b(sim_lock_dos|attack_type[^\w]*dos|mqtt[^\w]?broker[^\w]?flood|denial[^\w]?pattern|flood[^\w]?intensity)\b/i,
    headline: 'Heavy traffic / possible overload (DoS-style)',
    detail: 'The system logged very busy or flooding-type MQTT traffic for this device.',
  },
  {
    re: /\b(sim_cam_spoof|attack_type[^\w]*spoofing|command[^\w]?spoofing|identity[^\w]?\/[^\w]?command[^\w]?spoof)/i,
    headline: 'Fake or stolen identity (spoofing)',
    detail: 'Commands or sender details did not match the trusted device profile.',
  },
  {
    re: /\banomaly[^\w]?\/[^\w]?attack[^\w]?traffic\b/i,
    headline: 'Unusual traffic flagged',
    detail: 'The alert is a general “something looks wrong” flag — check time and device activity.',
  },
]

/** Map DB `alerts.message` / `type` tokens to human Layer‑2 rationale. */
function layer2AlertsFromMessages(alerts: ClassificationAlertSlice[]): InsightReason[] {
  const out: InsightReason[] = []
  const corpus = alerts
    .map((a) => `${a.type ?? ''} ${a.message ?? ''}`.trim())
    .join(' ')
  if (!corpus) return out
  const seen = new Set<string>()
  for (const h of ATTACK_HINTS) {
    if (h.re.test(corpus)) {
      const key = h.headline
      if (!seen.has(key)) {
        seen.add(key)
        out.push({ layer: 'L2', headline: h.headline, detail: h.detail })
      }
    }
  }
  if (alerts.some((a) => (a.type ?? '').toLowerCase() === 'security')) {
    if (!seen.has('access')) {
      out.push({
        layer: 'L2',
        headline: 'Lock or door security alert',
        detail: 'A security-type alert is open for this device (see message above).',
      })
      seen.add('access')
    }
  }
  const motionAlerts = alerts.filter((a) => (a.type ?? '').toLowerCase() === 'motion')
  if (motionAlerts.some((a) => /\bsensor\.glass\b/i.test(a.message ?? ''))) {
    out.push({
      layer: 'L2',
      headline: 'Glass break detection',
      detail: 'The glass break sensor reported activity — verify the event.',
    })
  }
  if (motionAlerts.some((a) => /\bsensor\.motion\b/i.test(a.message ?? ''))) {
    out.push({
      layer: 'L2',
      headline: 'Perimeter motion',
      detail: 'Recent motion was reported for the perimeter motion sensor.',
    })
  }
  if (
    motionAlerts.length > 0 &&
    !motionAlerts.some((a) => /\bsensor\.glass\b/i.test(a.message ?? '')) &&
    !motionAlerts.some((a) => /\bsensor\.motion\b/i.test(a.message ?? ''))
  ) {
    out.push({
      layer: 'L2',
      headline: 'Motion activity',
      detail: 'Recent motion or activity was reported for this device.',
    })
  }
  return out.slice(0, 4)
}

export function classifyDeviceSnapshot(
  device: ClassificationDeviceSnapshot,
  alerts: ClassificationAlertSlice[],
): DeviceClassification {
  const cid = canonicalDeviceId(device.canonicalId)
  const open = openAlertsForDevice(cid, device.numericDbId ?? null, alerts)
  const severityHigh = open.filter((a) =>
    ['critical', 'high', 'alert'].includes((a.severity ?? '').toLowerCase()),
  )
  const score = computeClassificationScore(device)
  const reasons: InsightReason[] = []

  if (device.status === 'offline') {
    reasons.push({
      layer: 'L1',
      headline: 'Device offline',
      detail: 'No fresh data from this device, so the score is lowered until it is back online.',
    })
  }

  const sec = device.securityStatus.toLowerCase()
  if (sec === 'critical' || sec === 'vulnerable') {
    reasons.push({
      layer: 'L1',
      headline: sec === 'critical' ? 'Critical security status' : 'Vulnerable security status',
      detail: `${sec === 'critical' ? 'Critical' : 'Vulnerable'} is stored for this device in the system — review and clear when fixed.`,
    })
  } else if (sec === 'alert') {
    reasons.push({
      layer: 'L1',
      headline: 'Alert status',
      detail: 'This device is marked “alert” in the registry — follow up on open items.',
    })
  } else if (sec === 'warning') {
    reasons.push({
      layer: 'L1',
      headline: 'Warning status',
      detail: 'Soft warning on file for this device — worth checking when you can.',
    })
  }

  if (device.firmwareStatus === 'critical' || device.firmwareStatus === 'outdated') {
    reasons.push({
      layer: 'L2',
      headline:
        device.firmwareStatus === 'critical' ? 'Firmware needs urgent update' : 'Firmware is out of date',
      detail: 'The device software version does not match the recommended level.',
    })
  }

  if (isPhysicalDoorLockId(cid) && device.locked === false) {
    reasons.push({
      layer: 'L2',
      headline: 'Lock is open',
      detail: 'A smart lock reports unlocked — physical access may be reduced.',
    })
  }

  reasons.push(...layer2AlertsFromMessages(open))

  if (severityHigh.length > 0) {
    const top = severityHigh[0]
    reasons.push({
      layer: 'L2',
      headline: 'Open high-priority alert',
      detail: top?.message
        ? `Latest: "${top.message.slice(0, 120)}${(top.message.length ?? 0) > 120 ? '…' : ''}"`
        : 'There is still an open alert for this device.',
    })
  }

  if (reasons.length === 0 && score >= 92) {
    reasons.push({
      layer: 'L1',
      headline: 'All clear',
      detail: 'No issues stood out for this device in this pass.',
    })
  }

  const layer1State =
    device.status === 'offline' || sec === 'critical' || sec === 'vulnerable' || sec === 'alert'
      ? 'Needs review'
      : sec === 'warning'
        ? 'Watch'
        : 'OK'

  const layer2State =
    device.firmwareStatus === 'critical' || isPhysicalDoorLockId(cid)
      ? device.locked === false
        ? 'Access risk'
        : device.firmwareStatus === 'critical'
          ? 'Update software'
          : 'OK'
      : severityHigh.length
        ? 'Alert open'
        : score >= 85
          ? 'OK'
          : 'Check details'

  return {
    score,
    layer1State,
    layer2State,
    reasons: reasons.slice(0, 6),
  }
}

/** Live category gauges: `classifyDeviceSnapshot` narrative; gauge `score` is NaN until a device exists in the DB. */
export function classifyDeviceForCategoryGauge(
  device: ClassificationDeviceSnapshot,
  alerts: ClassificationAlertSlice[],
): DeviceClassification {
  const cls = classifyDeviceSnapshot(device, alerts)
  if (isGaugePlaceholderDevice(device)) return { ...cls, score: Number.NaN }
  return { ...cls, score: classifyDeviceGaugeScore(device, alerts) }
}

export function placeholderSnapshot(canonicalId: string, label: string): ClassificationDeviceSnapshot {
  return {
    id: '',
    numericDbId: null,
    canonicalId,
    name: label,
    status: 'offline',
    securityStatus: 'healthy',
    firmwareVersion: undefined,
    firmwareStatus: 'updated',
    locked: undefined,
  }
}

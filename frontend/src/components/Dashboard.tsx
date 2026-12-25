import CyberTwinView from './CyberTwinView';
import {
  DeviceSecurityCategoryGaugePanel,
} from './DeviceSecurityGaugeGrid';
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from './ui/card';
import { Button } from './ui/button';
import { Badge } from './ui/badge';
import { Separator } from './ui/separator';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from './ui/dialog';
import {
  Shield,
  Camera,
  Lock,
  Unlock,
  AlertTriangle,
  Activity,
  Thermometer,
  LogOut,
  Home,
  Clock,
  Users,
  MapPin,
  Scan,
  Video,
  Loader2,
  CheckCircle2,
  CircleDot,
  RotateCcw,
} from 'lucide-react';
import axios from 'axios';
import { toast } from 'sonner';
import { ImageWithFallback } from './media/ImageWithFallback';
import { ThemeToggle } from './ThemeToggle';
import {
  alertService,
  deviceService,
  demoService,
  telemetryService,
  currentRoleFromToken,
  type AlertResponse,
  type DeviceResponse,
} from '@/services';
import {
  canonicalDeviceId,
  deviceDisplayName,
  isMotionSensorSectionId,
  isSecurityCameraId,
  isPhysicalDoorLockId,
  isWhitelistedDeviceId,
  WHITELISTED_DEVICE_IDS,
} from '@/lib/deviceRegistry';
import type { ClassificationAlertSlice } from '@/lib/securityClassification';
import {
  classificationAlertRowIsOpen,
  alertHideFromExecutiveRecentFeed,
  classificationAlertShowsActiveIncident,
  classificationAlertSuggestsActiveIncidentPattern,
  computeClassificationScore,
  dashboardOpenIncidentScorePenalty,
  securityIncidentHeadline,
} from '@/lib/securityClassification';
import { pickThermostatDisplayCelsius } from '@/lib/telemetryTemperature';

/** Dashboard polling interval — chained after each refresh completes; hidden tabs use a slower cadence. */
const DASHBOARD_POLL_INTERVAL_MS = 8000;
const DASHBOARD_POLL_INTERVAL_HIDDEN_MS = 60_000;

const TOAST_DASH_DEVICES = 'dashboard-fetch-devices';
const TOAST_DASH_ALERTS = 'dashboard-fetch-alerts';

/** Longest canonical ids first so we never replace a substring inside another id (e.g. `sensor` vs `sensor.smoke`). */
const CANONICAL_IDS_FOR_MESSAGE_REPLACE = [...WHITELISTED_DEVICE_IDS].sort((a, b) => b.length - a.length);

/** Replace dotted canonical device ids in alert copy with registry labels (Recent Events only). */
function humanizeDashboardMessage(message: string, canonicalHint?: string | null): string {
  let out = message;
  const hint = canonicalHint != null ? canonicalDeviceId(canonicalHint) : '';
  if (hint && out.includes(hint)) {
    out = out.split(hint).join(deviceDisplayName(hint, hint));
  }
  for (const id of CANONICAL_IDS_FOR_MESSAGE_REPLACE) {
    if (out.includes(id)) {
      out = out.split(id).join(deviceDisplayName(id, id));
    }
  }
  return out;
}

/** Visible recent-event rows — large enough to surface DB alerts ahead of fillers. */
const RECENT_EVENTS_MAX = 22;

/** Time label for MQTT / API alerts in Recent Events. */
function formatRecentAlertTime(iso?: string | null): string {
  if (iso == null || iso === '') return 'Recent';
  const d = Date.parse(iso);
  if (Number.isNaN(d)) return 'Recent';
  const deltaMs = Date.now() - d;
  const sec = Math.floor(deltaMs / 1000);
  if (sec < 45) return 'Just now';
  const min = Math.floor(sec / 60);
  if (min < 60) return `${min}m ago`;
  const hrs = Math.floor(min / 60);
  if (hrs < 48) return `${hrs}h ago`;
  return new Date(d).toLocaleString(undefined, {
    month: 'short',
    day: 'numeric',
    hour: 'numeric',
    minute: '2-digit',
  });
}

/** Absolute local time for scan report lines (tied to SQLite `created_at` / device `updated_at`). */
function formatScanReportInstant(iso?: string | null): string | null {
  if (iso == null || iso === '') return null;
  const d = Date.parse(iso);
  if (Number.isNaN(d)) return null;
  return new Date(d).toLocaleString(undefined, {
    month: 'short',
    day: 'numeric',
    year: 'numeric',
    hour: 'numeric',
    minute: '2-digit',
    second: '2-digit',
  });
}

/** Single Recent Events line: attack headline first, fallback to humanized API message. */
function formatRecentSecurityFeedLine(a: DashboardAlert): string {
  const headline = securityIncidentHeadline(a.message);
  if (!headline) {
    return humanizeDashboardMessage(a.message, a.canonicalDeviceId);
  }
  const cid = a.canonicalDeviceId != null ? canonicalDeviceId(a.canonicalDeviceId) : '';
  const devLabel = cid !== '' ? deviceDisplayName(cid, cid) : null;
  return devLabel ? `${headline} · ${devLabel}` : headline;
}

interface DashboardProps {
  onLogout: () => void;
  onViewVulnerabilities: () => void;
  onViewSecurityHistory: () => void;
  onViewDeviceManagement: () => void;
  onViewProfile?: () => void;
  onViewAdminUsers?: () => void;
  /** Navigate to device detail with API row; used from Smart Hub when a concrete at-risk device exists. */
  onViewThreatDevice?: (device: DeviceResponse) => void;
}

interface Device {
  id: string;
  /** Canonical API device.name (e.g. lock.main) */
  canonicalId: string;
  /** Friendly label for UI */
  name: string;
  location: string;
  status: 'online' | 'offline';
  /** Raw API security_status (healthy | warning | alert | critical) */
  securityStatus: string;
  locked?: boolean;
  /** API: device marked isolated (SoC / manual) */
  networkIsolated?: boolean;
  /** ISO timestamp of last device row update (API `updated_at`) */
  updatedAt?: string | null;
  active?: boolean;
  firmwareVersion?: string;
  /** UI firmware risk tier (aligned with security when no separate firmware signal) */
  firmwareStatus?: 'updated' | 'outdated' | 'critical';
  /** API: device is behind the type’s latest registered firmware */
  isOutdated?: boolean;
}

type DashboardAlert = {
  id: string;
  message: string;
  type: 'critical' | 'warning' | 'info' | 'success';
  deviceId?: number | null;
  canonicalDeviceId?: string | null;
  time?: string;
  /** API alert status (e.g. open / closed) */
  status?: string;
  /** ISO timestamp from API `created_at` */
  createdAt?: string | null;
  /** Raw API fields for Layer 1 & 2 classification */
  apiSeverity?: string;
  apiType?: string;
  apiSource?: string;
};

/** Snapshot returned after a successful dashboard refresh (for scans / gap analysis without stale closures). */
type DashboardDataSnapshot = { devices: Device[]; alerts: DashboardAlert[] };

/** UI severity for Recent Events: critical = red, warning = amber/orange, info/success = neutral/nominal. */
function mapApiSeverityToDisplayType(severity: string | undefined): DashboardAlert['type'] {
  const s = (severity ?? '').trim().toLowerCase();
  if (s === 'critical' || s === 'vulnerable') return 'critical';
  if (s === 'high' || s === 'alert' || s === 'medium' || s === 'warning') return 'warning';
  if (s === 'low') return 'info';
  return 'success';
}

/** Shown in Recent Events when posture is clean — no score impact. */
const NOMINAL_ACTIVITY_MESSAGES: readonly { message: string; type: 'info' | 'success' }[] = [
  { message: 'Device data synced successfully.', type: 'info' },
  { message: 'Perimeter check completed — no issues found.', type: 'success' },
  { message: 'System health check OK.', type: 'info' },
  { message: 'Secure connection to the hub verified.', type: 'success' },
  { message: 'Device list refreshed.', type: 'info' },
  { message: 'Environment sensors within normal range.', type: 'success' },
];

function pickNominalActivityRows(clock: number): DashboardAlert[] {
  const n = NOMINAL_ACTIVITY_MESSAGES.length;
  const start = ((clock % 97) + n) % n;
  const out: DashboardAlert[] = [];
  for (let i = 0; i < 4; i += 1) {
    const row = NOMINAL_ACTIVITY_MESSAGES[(start + i) % n]!;
    const displayType: 'info' | 'success' = row.type === 'success' ? 'success' : 'info';
    out.push({
      id: `nominal-${clock}-${start}-${i}`,
      message: humanizeDashboardMessage(row.message),
      type: displayType,
      time: 'Live',
    });
  }
  return out;
}

function securityTierPenalty(securityStatus: string): number {
  const s = securityStatus.toLowerCase();
  if (s === 'critical') return 22;
  if (s === 'vulnerable') return 18;
  if (s === 'alert') return 16;
  return 0;
}

function firmwareTierPenalty(firmwareStatus: Device['firmwareStatus']): number {
  if (firmwareStatus === 'critical') return 14;
  if (firmwareStatus === 'outdated') return 6;
  return 0;
}

function deviceRiskPenalty(d: Device): number {
  return Math.max(securityTierPenalty(d.securityStatus), firmwareTierPenalty(d.firmwareStatus));
}

function clampScore(n: number): number {
  return Math.max(0, Math.min(100, Math.round(n)));
}

/** Mean posture from registered devices alone (offline, registry tier, firmware) — prior to incident penalty. */
function meanAggregateDeviceScore(devices: Device[]): number {
  if (devices.length === 0) return 100;
  let sum = 0;
  for (const d of devices) {
    sum += computeDeviceHealthScore(d);
  }
  return clampScore(sum / devices.length);
}

/**
 * Per-device contribution (0–100); mirrored in `@/lib/securityClassification`.
 */
function computeDeviceHealthScore(d: Device): number {
  const n = Number.parseInt(d.id, 10);
  return computeClassificationScore({
    id: d.id,
    numericDbId: Number.isNaN(n) ? null : n,
    canonicalId: d.canonicalId,
    name: d.name,
    status: d.status,
    securityStatus: d.securityStatus,
    firmwareVersion: d.firmwareVersion,
    firmwareStatus: d.firmwareStatus,
    locked: d.locked,
  });
}

/**
 * Mean device health minus open MQTT / telemetry incident penalty —
 * aligns headline score with live threats (`dashboardOpenIncidentScorePenalty`).
 */
function computeDashboardSecurityScore(
  devices: Device[],
  alertSlices?: ClassificationAlertSlice[],
): number {
  const mean = meanAggregateDeviceScore(devices);
  const penalty =
    alertSlices != null && alertSlices.length > 0 ? dashboardOpenIncidentScorePenalty(alertSlices) : 0;
  return clampScore(mean - penalty);
}

/** True when devices.security_status is a genuine compromise tier (not firmware drift). */
function isDbSecurityIssueStatus(status: string): boolean {
  const s = status.toLowerCase();
  return s === 'vulnerable' || s === 'critical' || s === 'alert';
}

/** Dashboard event severity from device posture (whitelisted devices only). */
function deviceIssueEventType(d: Device): 'critical' | 'warning' | 'info' | null {
  const s = d.securityStatus.toLowerCase();
  if (s === 'critical' || s === 'vulnerable' || s === 'alert' || d.firmwareStatus === 'critical') {
    return 'critical';
  }
  if (s === 'warning') return 'warning';
  if (d.firmwareStatus === 'outdated') return 'info';
  return null;
}

function dashboardAlertToClassificationSlice(a: DashboardAlert): ClassificationAlertSlice {
  return {
    deviceId: a.deviceId ?? null,
    canonicalDeviceId: a.canonicalDeviceId ?? null,
    type: a.apiType ?? null,
    severity: a.apiSeverity ?? null,
    message: a.message,
    /** Missing status must not infer “open” — that kept incidents sticky after backend closed rows. */
    status: a.status ?? '',
    source: a.apiSource ?? null,
  };
}

/** Recent Events rail — visibility split lives in `@/lib/securityClassification` (`alertHideFromExecutiveRecentFeed`). */
function shouldExcludeRoutineFromRecentFeed(a: DashboardAlert): boolean {
  return alertHideFromExecutiveRecentFeed(dashboardAlertToClassificationSlice(a));
}

function dashboardAlertIsOpen(a: DashboardAlert): boolean {
  return classificationAlertRowIsOpen(dashboardAlertToClassificationSlice(a));
}

/** Group open alerts for the scan report — one row per device when possible. */
function scanAlertDeviceKey(a: DashboardAlert): string {
  const cid = a.canonicalDeviceId != null ? canonicalDeviceId(a.canonicalDeviceId) : '';
  if (cid !== '') return `cid:${cid}`;
  if (a.deviceId != null) return `num:${a.deviceId}`;
  return `alert:${a.id}`;
}

function findDeviceForScanKey(key: string, devices: Device[]): Device | undefined {
  if (key.startsWith('cid:')) {
    const c = key.slice(4);
    return devices.find((d) => canonicalDeviceId(d.canonicalId) === c);
  }
  if (key.startsWith('num:')) {
    const n = key.slice(4);
    return devices.find((d) => d.id === String(n));
  }
  return undefined;
}

/** Scan score: baseline device mean + containment-specific penalty (open incidents excluding routine perimeter motion). */
function computeScanSecurityScore(devices: Device[], alerts: DashboardAlert[]): number {
  const base = meanAggregateDeviceScore(devices);
  const openIncidents = alerts
    .filter((a) => !shouldExcludeRoutineFromRecentFeed(a))
    .filter((a) => dashboardAlertIsOpen(a))
    .filter((a) => classificationAlertShowsActiveIncident(dashboardAlertToClassificationSlice(a)));
  const distinctKeys = [...new Set(openIncidents.map((a) => scanAlertDeviceKey(a)))];
  if (distinctKeys.length === 0) return base;
  let penalty = 0;
  for (const key of distinctKeys) {
    const dev = findDeviceForScanKey(key, devices);
    const isolated = dev?.networkIsolated === true;
    penalty += isolated ? 9 : 18;
  }
  penalty = Math.min(penalty, 55);
  return clampScore(base - penalty);
}

function buildGroupedScanFeedLines(
  devices: Device[],
  sortedAlerts: DashboardAlert[],
): { lines: string[]; isolatedTouchedIds: Set<string> } {
  const byKey = new Map<string, DashboardAlert[]>();
  for (const a of sortedAlerts) {
    const k = scanAlertDeviceKey(a);
    if (!byKey.has(k)) byKey.set(k, []);
    byKey.get(k)!.push(a);
  }
  const orderedKeys: string[] = [];
  for (const a of sortedAlerts) {
    const k = scanAlertDeviceKey(a);
    if (!orderedKeys.includes(k)) orderedKeys.push(k);
  }
  const lines: string[] = [];
  const isolatedTouchedIds = new Set<string>();
  for (const key of orderedKeys) {
    const group = byKey.get(key)!;
    const headlines: string[] = [];
    for (const x of group) {
      const h = securityIncidentHeadline(x.message);
      if (h && !headlines.includes(h)) headlines.push(h);
    }
    const dev = findDeviceForScanKey(key, devices);
    let devLabel: string | null = null;
    for (const x of group) {
      const xc = x.canonicalDeviceId != null ? canonicalDeviceId(x.canonicalDeviceId) : '';
      if (xc !== '') {
        devLabel = deviceDisplayName(xc, xc);
        break;
      }
    }
    if (devLabel == null && dev != null) devLabel = dev.name;

    const createdTimes = group
      .map((x) => x.createdAt)
      .filter((t): t is string => t != null && String(t).trim() !== '');
    const parsed = createdTimes.map((t) => Date.parse(t)).filter((n) => !Number.isNaN(n));
    let recordedSuffix = '';
    if (parsed.length > 0) {
      const lo = Math.min(...parsed);
      const hi = Math.max(...parsed);
      if (hi - lo < 60_000) {
        const lbl = formatScanReportInstant(new Date(lo).toISOString());
        if (lbl) recordedSuffix = ` · Detected at ${lbl}`;
      } else {
        const first = formatScanReportInstant(new Date(lo).toISOString());
        const latest = formatScanReportInstant(new Date(hi).toISOString());
        if (first && latest) recordedSuffix = ` · First seen ${first} · Last update ${latest}`;
      }
    }

    let line: string;
    if (headlines.length > 0) {
      const left = headlines.length === 1 ? headlines[0]! : headlines.join('; ');
      line = devLabel != null && devLabel !== '' ? `${left} · ${devLabel}` : left;
    } else {
      line = formatRecentSecurityFeedLine(group[0]!);
    }
    if (dev?.networkIsolated === true) {
      line += ' — quarantined';
      isolatedTouchedIds.add(dev.id);
    }
    line += recordedSuffix;
    lines.push(line);
  }
  return { lines, isolatedTouchedIds };
}

/** Best-effort label for SOC quarantine rows: grouped scan lines only cover open alerts; closed contained alerts stay in history by device join. */
function latestContainedIncidentHeadlineForDevice(device: Device, alerts: DashboardAlert[]): string | null {
  const cid = canonicalDeviceId(device.canonicalId);
  const nid = Number.parseInt(device.id, 10);
  const rows = alerts.filter((a) => {
    if (a.canonicalDeviceId != null && canonicalDeviceId(a.canonicalDeviceId) === cid) return true;
    if (!Number.isNaN(nid) && a.deviceId === nid) return true;
    return false;
  });
  const ts = (a: DashboardAlert) => {
    const n = Date.parse(String(a.createdAt ?? ''));
    return Number.isNaN(n) ? 0 : n;
  };
  rows.sort((a, b) => ts(b) - ts(a));

  const toSlice = (a: DashboardAlert): ClassificationAlertSlice => ({
    deviceId: a.deviceId ?? null,
    canonicalDeviceId: a.canonicalDeviceId ?? null,
    type: a.apiType ?? null,
    severity: a.apiSeverity ?? null,
    message: a.message,
    status: a.status ?? null,
    source: a.apiSource ?? null,
  });

  for (const a of rows) {
    const h = securityIncidentHeadline(a.message);
    if (h != null && h.trim() !== '') return h;
    if (classificationAlertSuggestsActiveIncidentPattern(toSlice(a))) return 'Contained attack';
  }
  return null;
}

/** Scan modal copy: explain quarantine vs closed alert ticket (SOC containment). */
function formatContainedQuarantineScanLine(
  deviceName: string,
  incidentLabel: string | null,
  lastActivityFormatted: string | null,
): string {
  /** Match {@link buildGroupedScanFeedLines}: `Headline · Device — quarantined · …`. */
  const hub =
    lastActivityFormatted != null && lastActivityFormatted !== ''
      ? ` · Last hub update: ${lastActivityFormatted}`
      : '';
  if (incidentLabel != null && incidentLabel.trim() !== '') {
    return `${incidentLabel} · ${deviceName} — quarantined · Closed after containment${hub}`;
  }
  return `${deviceName} — quarantined · No matching open alert in the live feed. Check Security history for audit trail.${hub}`;
}

const SCAN_PROGRESS_STEPS = [
  'Loading devices…',
  'Loading alerts…',
  'Building summary…',
] as const;

/** Expected calm state used only as a comparison benchmark (not current hub status). */
const SCAN_GAP_BASELINE_CYBERTWIN =
  'Healthy devices, no attack alerts, no quarantine. This is the goal we compare to—not your live status.';

type ScanGapResult = {
  snapshotLabel: string;
  baseline: string;
  currentLines: string[];
  action: string;
  postureConclusion: string;
  score: number;
  /** True when the scan shows no real issues and the score is at 100%. */
  currentStateReassuring: boolean;
};

function buildScanGapResult(devices: Device[], alerts: DashboardAlert[], snapshotAt: Date): ScanGapResult {
  const lines: string[] = [];
  const seen = new Set<string>();

  const openAttackClass = alerts.filter(
    (a) =>
      !shouldExcludeRoutineFromRecentFeed(a) &&
      dashboardAlertIsOpen(a) &&
      classificationAlertShowsActiveIncident(dashboardAlertToClassificationSlice(a)),
  );
  const openDistinctAttackDevices = new Set(openAttackClass.map((a) => scanAlertDeviceKey(a))).size;
  const isolatedCount = devices.filter((d) => d.networkIsolated === true).length;

  const openSecurityFeed = alerts
    .filter((a) => !shouldExcludeRoutineFromRecentFeed(a))
    .filter((a) => dashboardAlertIsOpen(a));

  const sortedAlerts = [...openSecurityFeed].sort((a, b) => {
    const ia = classificationAlertShowsActiveIncident(dashboardAlertToClassificationSlice(a)) ? 1 : 0;
    const ib = classificationAlertShowsActiveIncident(dashboardAlertToClassificationSlice(b)) ? 1 : 0;
    return ib - ia;
  });

  const { lines: groupedFeedLines, isolatedTouchedIds } = buildGroupedScanFeedLines(devices, sortedAlerts);
  let concreteCount = 0;
  for (const line of groupedFeedLines) {
    if (line && !seen.has(line)) {
      seen.add(line);
      lines.push(line);
      concreteCount += 1;
    }
    if (lines.length >= 8) break;
  }

  for (const d of devices) {
    if (d.networkIsolated !== true) continue;
    if (isolatedTouchedIds.has(d.id)) continue;
    const touched = formatScanReportInstant(d.updatedAt ?? null);
    const recap = latestContainedIncidentHeadlineForDevice(d, alerts);
    const row = formatContainedQuarantineScanLine(d.name, recap, touched);
    if (!seen.has(row)) {
      seen.add(row);
      lines.push(row);
      concreteCount += 1;
    }
    if (lines.length >= 8) break;
  }

  const deviceAdds: string[] = [];
  for (const d of devices) {
    if (computeDeviceHealthScore(d) >= 100) continue;
    const bits: string[] = [];
    if (d.status === 'offline') bits.push('offline or not reporting');
    const sec = d.securityStatus.toLowerCase();
    if (sec !== 'healthy') bits.push(`security status: ${d.securityStatus}`);
    if (d.firmwareStatus === 'outdated') bits.push('software update recommended');
    if (d.firmwareStatus === 'critical') bits.push('software update urgent');
    if (isPhysicalDoorLockId(d.canonicalId) && d.locked === false) bits.push('lock open when it should be closed');
    if (bits.length === 0) continue;
    const row = `${d.name}: ${bits.join('; ')}.`;
    if (!seen.has(row)) {
      seen.add(row);
      deviceAdds.push(row);
    }
  }
  const lenBeforeDeviceAdds = lines.length;
  lines.push(...deviceAdds.slice(0, 12 - lines.length));
  concreteCount += lines.length - lenBeforeDeviceAdds;

  const hadConcreteFindings = concreteCount > 0;
  if (!hadConcreteFindings) {
    lines.push('No open alerts. No quarantined devices.');
  }

  const score = computeScanSecurityScore(devices, alerts);
  const gap = 100 - score;
  const action =
    gap <= 0 ? `Security score: ${score}%.` : `Security score: ${score}% (target 100%).`;

  let postureConclusion: string;
  if (openDistinctAttackDevices === 0 && isolatedCount === 0) {
    postureConclusion = 'No active attack alerts. No quarantined devices.';
  } else if (openDistinctAttackDevices === 0 && isolatedCount > 0) {
    postureConclusion = 'No open alerts. At least one device is still quarantined.';
  } else {
    postureConclusion = 'Open alerts are listed under Current.';
  }

  const snapshotLabel = snapshotAt.toLocaleString(undefined, {
    month: 'short',
    day: 'numeric',
    year: 'numeric',
    hour: 'numeric',
    minute: '2-digit',
    second: '2-digit',
  });

  const currentStateReassuring = !hadConcreteFindings && score >= 100;

  return {
    snapshotLabel,
    baseline: SCAN_GAP_BASELINE_CYBERTWIN,
    currentLines: lines.slice(0, 10),
    action,
    postureConclusion,
    score,
    currentStateReassuring,
  };
}

/** Strip internal bootstrap `location` values — not meaningful dashboard copy for end users. */
function userFacingDeviceLocation(raw: string | undefined | null): string | null {
  const s = (raw ?? '').trim();
  if (!s) return null;
  const low = s.toLowerCase();
  if (low === 'catalog seed' || low === 'demo seed') return null;
  return s;
}

function mapDeviceFromApi(device: DeviceResponse): Device {
  const canonicalId = canonicalDeviceId(device.name);
  const displayName = deviceDisplayName(device.name, device.name);
  const rawType = (device.type || '').toLowerCase();
  const location = device.location || 'Simulator';
  const status = device.status === 'online' ? 'online' : 'offline';
  const securityStatus = (device.security_status || 'healthy').toLowerCase();
  const outdatedFromRegistry = device.is_outdated === true;
  let firmwareStatus: Device['firmwareStatus'];
  if (!outdatedFromRegistry) {
    firmwareStatus = 'updated';
  } else if (
    securityStatus === 'critical' ||
    securityStatus === 'alert' ||
    securityStatus === 'vulnerable'
  ) {
    firmwareStatus = 'critical';
  } else {
    firmwareStatus = 'outdated';
  }
  const rawFw = device.firmware_version?.trim();
  const firmwareVersion =
    rawFw != null && rawFw !== '' ? (rawFw.startsWith('v') ? rawFw : `v${rawFw}`) : undefined;

  let locked: boolean | undefined;
  if (isPhysicalDoorLockId(canonicalId)) {
    locked = device.is_locked === true;
  } else {
    locked = undefined;
  }

  return {
    id: String(device.id),
    canonicalId,
    name: displayName,
    location,
    status,
    securityStatus,
    active: status === 'online',
    locked,
    networkIsolated: device.is_network_isolated === true,
    updatedAt: device.updated_at ?? null,
    firmwareVersion,
    firmwareStatus,
    isOutdated: outdatedFromRegistry,
  };
}

/** Map API device.id → canonical name — string keys avoid alert/device join misses when ids deserialize oddly. */
function buildDeviceIdToCanonicalMap(rows: DeviceResponse[]): Map<string, string> {
  const m = new Map<string, string>();
  for (const d of rows) {
    m.set(String(d.id), canonicalDeviceId(d.name));
  }
  return m;
}

export function Dashboard({
  onLogout,
  onViewVulnerabilities,
  onViewSecurityHistory,
  onViewDeviceManagement,
  onViewProfile,
  onViewAdminUsers,
  onViewThreatDevice,
}: DashboardProps) {
  const myRole = currentRoleFromToken();
  const [apiDevices, setApiDevices] = useState<Device[]>([]);
  const [apiDeviceResponses, setApiDeviceResponses] = useState<DeviceResponse[]>([]);
  const [apiAlerts, setApiAlerts] = useState<DashboardAlert[]>([]);
  /** Quick Stats temperatures: `thermostat1` / `thermostat2`, °C from telemetry */
  const [floorTemperatures, setFloorTemperatures] = useState<{
    floor1: number | null;
    floor2: number | null;
  }>({ floor1: null, floor2: null });
  const [clearingAlerts, setClearingAlerts] = useState(false);
  const [scoreClock, setScoreClock] = useState(0);

  const [doors, setDoors] = useState<Device[]>([]);
  const [sensors, setSensors] = useState<Device[]>([]);
  const [togglingLockId, setTogglingLockId] = useState<number | null>(null);
  const [scanRunning, setScanRunning] = useState(false);
  const [scanStepIndex, setScanStepIndex] = useState(0);
  const [scanGapModalOpen, setScanGapModalOpen] = useState(false);
  const [scanGapResult, setScanGapResult] = useState<ScanGapResult | null>(null);
  const dashboardRefreshInFlightRef = useRef<Promise<DashboardDataSnapshot | null> | null>(null);
  /** Bumps when a forced refresh runs so older in-flight fetches skip `setState` (e.g. after demo reset). */
  const dashboardRefreshGenerationRef = useRef(0);

  const refreshDashboardData = useCallback(
    async (opts?: { force?: boolean }): Promise<DashboardDataSnapshot | null> => {
      const force = opts?.force === true;
      if (!force && dashboardRefreshInFlightRef.current) {
        return dashboardRefreshInFlightRef.current;
      }
      const gen = ++dashboardRefreshGenerationRef.current;
      const isCurrent = () => gen === dashboardRefreshGenerationRef.current;

      const run = (async (): Promise<DashboardDataSnapshot | null> => {
        let devicePayload: DeviceResponse[] = [];

        try {
          const deviceRes = await deviceService.getAll();
          devicePayload = deviceRes.data ?? [];
          toast.dismiss(TOAST_DASH_DEVICES);
        } catch (error) {
          if (axios.isAxiosError(error) && error.response?.status === 401) {
            return null;
          }
          console.error('Failed to load dashboard devices', error);
          let message = 'Cannot reach devices API.';
          if (axios.isAxiosError(error)) {
            if (!error.response) {
              message = 'Cannot reach API — run the CyberTwin backend on port 8000 (e.g. docker compose backend).';
            } else if (error.response.status === 401) {
              message = 'Session expired or not signed in — refresh the page and log in.';
            } else {
              message = `Devices failed (${error.response.status}).`;
            }
          }
          toast.error(`${message} Category gauges stay empty until this succeeds.`, {
            id: TOAST_DASH_DEVICES,
            duration: 12_000,
          });
          if (!isCurrent()) return null;
          setApiDevices([]);
          setApiDeviceResponses([]);
          setApiAlerts([]);
          setFloorTemperatures({ floor1: null, floor2: null });
          return null;
        }

        const whitelistedRows = devicePayload.filter((d) =>
          isWhitelistedDeviceId(canonicalDeviceId(d.name)),
        );
        const mappedDevices = whitelistedRows.map(mapDeviceFromApi);
        if (!isCurrent()) return null;
        setApiDevices(mappedDevices);
        setApiDeviceResponses(whitelistedRows);

        const deviceIdToCanonical = buildDeviceIdToCanonicalMap(whitelistedRows);

        let alertsPayload: AlertResponse[] = [];
        try {
          const alertsRes = await alertService.getAll();
          alertsPayload = alertsRes.data ?? [];
          toast.dismiss(TOAST_DASH_ALERTS);
        } catch (error) {
          console.error('Failed to load alerts', error);
          const is403 = axios.isAxiosError(error) && error.response?.status === 403;
          toast.warning(
            is403
              ? 'Alerts unavailable for this account role — sign in as analyst/admin or update the API.'
              : 'Alerts feed unavailable — gauges still use device posture + any alerts that load next time.',
            { id: TOAST_DASH_ALERTS, duration: 10_000 },
          );
        }

        const mappedAlerts: DashboardAlert[] = alertsPayload
          .filter((alert) => {
            if (alert.device_id == null) return true;
            const cid = deviceIdToCanonical.get(String(alert.device_id));
            if (cid == null) return false;
            return isWhitelistedDeviceId(cid);
          })
          .map((alert) => ({
            id: String(alert.id),
            message: alert.message,
            type: mapApiSeverityToDisplayType(alert.severity),
            deviceId: alert.device_id ?? null,
            canonicalDeviceId:
              alert.device_id != null ? deviceIdToCanonical.get(String(alert.device_id)) ?? null : null,
            status: alert.status,
            createdAt: alert.created_at ?? null,
            apiSeverity: alert.severity,
            apiType: alert.type,
            apiSource: alert.source,
          }));
        if (!isCurrent()) return null;
        setApiAlerts(mappedAlerts);

        const fetchThermostatC = async (canonical: string): Promise<number | null> => {
          const row = whitelistedRows.find((d) => canonicalDeviceId(d.name) === canonical);
          if (!row) return null;
          try {
            const telemetryRes = await telemetryService.getByDevice(row.id);
            const rows = telemetryRes.data ?? [];
            return pickThermostatDisplayCelsius(rows);
          } catch (err) {
            console.error(`Failed temperature telemetry (${canonical})`, err);
            return null;
          }
        };
        const [temp1, temp2] = await Promise.all([
          fetchThermostatC('thermostat1'),
          fetchThermostatC('thermostat2'),
        ]);
        if (!isCurrent()) return null;
        setFloorTemperatures({ floor1: temp1, floor2: temp2 });
        if (!isCurrent()) return null;
        setScoreClock((c) => c + 1);
        return { devices: mappedDevices, alerts: mappedAlerts };
      })();

      dashboardRefreshInFlightRef.current = run;
      void run.finally(() => {
        if (dashboardRefreshInFlightRef.current === run) {
          dashboardRefreshInFlightRef.current = null;
        }
      });
      return run;
    },
    [],
  );

  const handleScanSystem = useCallback(async () => {
    setScanRunning(true);
    setScanStepIndex(0);
    let snap = await refreshDashboardData();
    if (!snap) {
      toast.error('Scan failed — could not load data. Check the server.', { duration: 5000 });
      setScanRunning(false);
      return;
    }
    for (let i = 0; i < SCAN_PROGRESS_STEPS.length; i++) {
      setScanStepIndex(i);
      await new Promise<void>((resolve) => window.setTimeout(resolve, 1180 + i * 220));
    }
    snap = (await refreshDashboardData({ force: true })) ?? snap;
    setScanGapResult(buildScanGapResult(snap.devices, snap.alerts, new Date()));
    setScanRunning(false);
    setScanGapModalOpen(true);
  }, [refreshDashboardData]);

  useEffect(() => {
    let cancelled = false;
    let timeoutId = 0;

    const scheduleNext = () => {
      const ms =
        document.visibilityState === 'visible'
          ? DASHBOARD_POLL_INTERVAL_MS
          : DASHBOARD_POLL_INTERVAL_HIDDEN_MS;
      timeoutId = window.setTimeout(loop, ms);
    };

    const loop = () => {
      if (cancelled) return;
      void (async () => {
        await refreshDashboardData();
        if (!cancelled) scheduleNext();
      })();
    };

    void refreshDashboardData();
    scheduleNext();

    return () => {
      cancelled = true;
      window.clearTimeout(timeoutId);
    };
  }, [refreshDashboardData]);

  useEffect(() => {
    const id = window.setInterval(() => setScoreClock((c) => c + 1), 30000);
    return () => window.clearInterval(id);
  }, []);

  const handleClearAlerts = async () => {
    setClearingAlerts(true);
    /** Invalidate any in-flight poll so stale GET results cannot overwrite this reset. */
    dashboardRefreshGenerationRef.current += 1;
    try {
      const { data } = await demoService.resetSecurityState();
      const mq = data.mqtt_lab_pause;
      toast.success(
        `Cleared ${data.alerts_deleted} alert(s), reset ${data.devices_reset} device(s).` +
          (mq === true
            ? ' Attack simulators paused (MQTT).' 
            : mq === false
              ? ' MQTT did not pause simulators — alerts may return until you restart compose or reinstall paho-mqtt in the backend image.'
              : ''),
        { duration: mq === false ? 8000 : 4500 },
      );
      /** Apply after API success — avoids a blank dashboard flash then reload when reset is forbidden (403). */
      setApiAlerts([]);
      setApiDevices((prev) =>
        prev.map((d) => ({
          ...d,
          securityStatus: 'healthy',
          networkIsolated: false,
          locked: isPhysicalDoorLockId(d.canonicalId) ? true : d.locked,
        })),
      );
      setApiDeviceResponses((prev) =>
        prev.map((r) => ({
          ...r,
          security_status: 'healthy',
          is_network_isolated: false,
          is_locked: isPhysicalDoorLockId(canonicalDeviceId(r.name)) ? true : r.is_locked,
        })),
      );
    } catch (err) {
      console.error('Failed to reset demo security state', err);
      toast.error('Reset failed. Sign in as admin or analyst, or check the server.', { duration: 5000 });
    } finally {
      await refreshDashboardData({ force: true });
      setClearingAlerts(false);
    }
  };

  const cameras = useMemo(
    () => apiDevices.filter((device) => isSecurityCameraId(device.canonicalId)),
    [apiDevices],
  );

  /** Mirrors `devices.is_network_isolated` for whitelisted dashboard devices (bridge auto‑isolate after attack payloads). */
  const networkIsolatedExecutiveCount = useMemo(
    () => apiDevices.filter((d) => d.networkIsolated === true).length,
    [apiDevices],
  );

  /** Quick Stats climate rows tie to MQTT thermostats; show isolation badges like cameras/locks when DB flags quarantine. */
  const thermostat1Device = useMemo(
    () => apiDevices.find((d) => canonicalDeviceId(d.canonicalId) === 'thermostat1'),
    [apiDevices],
  );
  const thermostat2Device = useMemo(
    () => apiDevices.find((d) => canonicalDeviceId(d.canonicalId) === 'thermostat2'),
    [apiDevices],
  );

  const classificationAlertSlices = useMemo(
    (): ClassificationAlertSlice[] => apiAlerts.map(dashboardAlertToClassificationSlice),
    [apiAlerts],
  );

  const securityScore = useMemo(
    () => computeDashboardSecurityScore(apiDevices, classificationAlertSlices),
    [apiDevices, classificationAlertSlices],
  );

  /** Open rows only — closed alerts never keep the dashboard in incident-red posture. */
  const hasActiveIncidentAttack = useMemo(
    () => classificationAlertSlices.some(classificationAlertShowsActiveIncident),
    [classificationAlertSlices],
  );

  const overallStatus = useMemo((): 'secure' | 'warning' | 'critical' => {
    const hasSevereDb = apiDevices.some((d) => {
      const s = d.securityStatus.toLowerCase();
      return s === 'critical' || s === 'vulnerable' || s === 'alert';
    });
    if (hasSevereDb) return 'critical';
    if (securityScore < 48) return 'critical';
    const hasWarningDevice = apiDevices.some((d) => d.securityStatus.toLowerCase() === 'warning');
    if (hasWarningDevice || securityScore < 85) return 'warning';
    return 'secure';
  }, [apiDevices, securityScore]);

  /** devices.security_status only (vulnerable / critical / alert) — not firmware drift or alert feed. */
  const dbSecurityIssueDeviceCount = useMemo(
    () => apiDevices.filter((d) => isDbSecurityIssueStatus(d.securityStatus)).length,
    [apiDevices],
  );

  const showRedAlertBar =
    overallStatus === 'critical' || overallStatus === 'warning' || hasActiveIncidentAttack;
  /** Top banner + hub: incidents use critical red even when aggregate score stays high. */
  const alertToneCritical = overallStatus === 'critical' || hasActiveIncidentAttack;

  useEffect(() => {
    const apiDoors = apiDevices.filter((device) => isPhysicalDoorLockId(device.canonicalId));
    if (apiDoors.length > 0) {
      setDoors(apiDoors);
    }
  }, [apiDevices]);

  useEffect(() => {
    const apiSensors = apiDevices.filter((device) => isMotionSensorSectionId(device.canonicalId));
    if (apiSensors.length > 0) {
      setSensors(apiSensors);
    }
  }, [apiDevices]);

  const deviceIssueEvents = useMemo((): DashboardAlert[] => {
    const out: DashboardAlert[] = [];
    for (const d of apiDevices) {
      const severity = deviceIssueEventType(d);
      if (severity == null) continue;
      const sec = d.securityStatus.toLowerCase();
      const msg =
        sec !== 'healthy'
          ? `${d.name}: security ${d.securityStatus}`
          : d.firmwareStatus === 'critical' || d.firmwareStatus === 'outdated'
            ? `${d.name}: firmware ${d.firmwareStatus}`
            : `${d.name}: attention required`;
      out.push({
        id: `device-${d.id}-${d.securityStatus}`,
        message: msg,
        type: severity,
        deviceId: Number(d.id),
        canonicalDeviceId: d.canonicalId,
        time: 'Live',
      });
    }
    return out;
  }, [apiDevices]);

  const hasUnusualActivity = overallStatus !== 'secure' || hasActiveIncidentAttack;

  /** Smart Hub + action button: incidents use compromise styling even when aggregate posture score is still high. */
  const hubIncidentOrCriticalTone = hasActiveIncidentAttack || overallStatus === 'critical';
  const hubPolicyWarningTone = overallStatus === 'warning' && !hasActiveIncidentAttack;

  /** Prefer registry severe posture; then firmware/other risk (detail seed). */
  const primaryThreatDeviceResponse = useMemo((): DeviceResponse | null => {
    for (const raw of apiDeviceResponses) {
      if (isDbSecurityIssueStatus(raw.security_status ?? '')) return raw;
    }
    for (const raw of apiDeviceResponses) {
      const mapped = mapDeviceFromApi(raw);
      if (deviceIssueEventType(mapped) === 'critical') return raw;
    }
    for (const raw of apiDeviceResponses) {
      const mapped = mapDeviceFromApi(raw);
      if (deviceRiskPenalty(mapped) > 0) return raw;
    }
    return null;
  }, [apiDeviceResponses]);

  const handleSmartHubThreatAction = useCallback(() => {
    if (primaryThreatDeviceResponse && onViewThreatDevice) {
      onViewThreatDevice(primaryThreatDeviceResponse);
      return;
    }
    onViewSecurityHistory();
  }, [primaryThreatDeviceResponse, onViewThreatDevice, onViewSecurityHistory]);

  /** Open alerts only: quarantine auto-closes attack rows so contained incidents do not stay “active” in the feed. */
  const recentFeedApiAlerts = useMemo(
    () =>
      apiAlerts.filter((a) => !shouldExcludeRoutineFromRecentFeed(a) && dashboardAlertIsOpen(a)),
    [apiAlerts],
  );

  const recentEvents = useMemo(() => {
    const hasSecurityFeedAlerts = recentFeedApiAlerts.length > 0;
    const parseTs = (a: DashboardAlert) => (a.createdAt ? Date.parse(a.createdAt) : 0);

    const fromApiStyled = recentFeedApiAlerts.map((a) => ({
      ...a,
      message: formatRecentSecurityFeedLine(a),
      time: formatRecentAlertTime(a.createdAt),
    }));
    const fromApiSorted = [...fromApiStyled].sort((a, b) => parseTs(b) - parseTs(a));
    const seenDisplayLine = new Set<string>();
    const fromApiDeduped: typeof fromApiStyled = [];
    for (const row of fromApiSorted) {
      if (seenDisplayLine.has(row.message)) continue;
      seenDisplayLine.add(row.message);
      fromApiDeduped.push(row);
    }

    const deviceStyled = deviceIssueEvents.map((e) => ({
      ...e,
      message: humanizeDashboardMessage(e.message, e.canonicalDeviceId),
    }));

    let merged: DashboardAlert[];
    if (hasSecurityFeedAlerts) {
      // Attack / incident alerts first (newest at top), then live posture issues.
      merged = [...fromApiDeduped, ...deviceStyled];
    } else {
      merged = [...deviceStyled];
      if (overallStatus === 'secure') {
        merged = [...merged, ...pickNominalActivityRows(scoreClock)];
      }
    }

    const seen = new Set<string>();
    const deduped: DashboardAlert[] = [];
    for (const e of merged) {
      if (seen.has(e.id)) continue;
      seen.add(e.id);
      deduped.push(e);
    }

    const top = deduped.slice(0, RECENT_EVENTS_MAX);
    if (top.length === 0) {
      return pickNominalActivityRows(scoreClock).slice(0, 5);
    }
    return top;
  }, [recentFeedApiAlerts, deviceIssueEvents, overallStatus, scoreClock]);

  const primaryRiskSummary = useMemo(() => {
    const criticalDev = apiDevices.find((d) => isDbSecurityIssueStatus(d.securityStatus));
    if (criticalDev) {
      return `${criticalDev.name} (${criticalDev.securityStatus})`;
    }
    const warnDev = apiDevices.find((d) => d.securityStatus.toLowerCase() === 'warning');
    if (warnDev) {
      return `${warnDev.name} (${warnDev.securityStatus})`;
    }
    if (overallStatus === 'warning' || overallStatus === 'critical') {
      return `Overall score ${securityScore}`;
    }
    return '';
  }, [apiDevices, overallStatus, securityScore]);

  const toggleDoorLock = async (doorId: string) => {
    const numericId = Number(doorId);
    if (Number.isNaN(numericId)) return;
    setTogglingLockId(numericId);
    try {
      const { data: updated } = await deviceService.toggleLock(numericId);
      const nextLocked = updated.is_locked === true;
      setDoors((prev) =>
        prev.map((d) => (Number(d.id) === numericId ? { ...d, locked: nextLocked } : d)),
      );
      setApiDevices((prev) =>
        prev.map((d) => (Number(d.id) === String(numericId) ? { ...d, locked: nextLocked } : d)),
      );
      setApiDeviceResponses((prev) =>
        prev.map((r) => (r.id === numericId ? { ...r, is_locked: nextLocked } : r)),
      );
      void refreshDashboardData({ force: true });
    } catch (err) {
      console.error(err);
      toast.error('Could not change lock state', {
        description: err instanceof Error ? err.message : 'Try again shortly.',
      });
    } finally {
      setTogglingLockId(null);
    }
  };

  return (
    <div className="min-h-screen bg-gradient-to-br from-slate-50 via-blue-50 to-indigo-50 dark:from-slate-900 dark:via-slate-800 dark:to-slate-900 transition-colors duration-300">
      {/* Header */}
      <header className="bg-white/80 dark:bg-slate-800/80 backdrop-blur-sm border-b border-slate-200 dark:border-slate-700 sticky top-0 z-10 shadow-sm">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-4">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-3">
              <img
                src="/cybertwin-logo.png"
                alt="CyberTwin"
                className="h-14 w-auto max-w-[240px] object-contain object-left rounded-lg ring-1 ring-slate-200/70 dark:ring-slate-500/50"
              />
              <div>
                <h1 className="sr-only">CyberTwin</h1>
                <p className="text-sm text-slate-500 dark:text-slate-400">Executive Overview</p>
              </div>
            </div>
            <div className="flex items-center gap-2">
              <ThemeToggle />
              {onViewProfile && (
                <Button
                  variant="outline"
                  onClick={onViewProfile}
                  className="border-slate-200 hover:bg-slate-50 dark:border-slate-600 dark:hover:bg-slate-700"
                >
                  <Users className="w-4 h-4 mr-2" />
                  Profile
                </Button>
              )}
              {myRole === 'admin' && onViewAdminUsers && (
                <Button
                  variant="outline"
                  onClick={onViewAdminUsers}
                  className="border-slate-200 hover:bg-slate-50 dark:border-slate-600 dark:hover:bg-slate-700"
                >
                  <Shield className="w-4 h-4 mr-2" />
                  Users
                </Button>
              )}
              <Button
                variant="outline"
                onClick={onViewDeviceManagement}
                className="border-slate-200 hover:bg-slate-50 dark:border-slate-600 dark:hover:bg-slate-700"
              >
                <Home className="w-4 h-4 mr-2" />
                Manage Devices
              </Button>
              <Button variant="outline" onClick={onLogout} className="border-slate-200 dark:border-slate-600">
                <LogOut className="w-4 h-4 mr-2" />
                Logout
              </Button>
            </div>
          </div>
        </div>
      </header>

      <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-8">
        {/* Critical / Warning posture — not driven by stale alert feed counts */}
        {showRedAlertBar && (
          <div
            role="alert"
            className="mb-6 flex w-full items-start gap-3 rounded-lg px-4 py-3 text-sm font-bold text-white shadow-lg"
            style={{
              backgroundColor: alertToneCritical ? '#dc2626' : '#d97706',
            }}
          >
            <AlertTriangle className="mt-0.5 h-5 w-5 shrink-0 !text-white" strokeWidth={2.5} aria-hidden />
            <div className="flex min-w-0 flex-1 flex-wrap items-center justify-between gap-4">
              <span className="text-sm font-bold uppercase tracking-widest !text-white">
                {hasActiveIncidentAttack ? (
                  <>
                    Security alerts require review.
                    {primaryRiskSummary ? ` (${primaryRiskSummary})` : ''}
                  </>
                ) : dbSecurityIssueDeviceCount > 0 ? (
                  <>
                    {dbSecurityIssueDeviceCount}{' '}
                    {dbSecurityIssueDeviceCount === 1 ? 'device needs attention' : 'devices need attention'}
                    {primaryRiskSummary ? ` — ${primaryRiskSummary}` : ''}
                  </>
                ) : (
                  <>
                    {overallStatus === 'warning' ? 'Heads up' : 'Status'}:{' '}
                    {overallStatus === 'critical' ? 'Critical' : 'Warning'} (score {securityScore}/100)
                    {primaryRiskSummary ? ` — ${primaryRiskSummary}` : ''}
                  </>
                )}
              </span>
              <button
                type="button"
                onClick={onViewVulnerabilities}
                className="shrink-0 rounded-md border-2 border-white bg-transparent px-3 py-2 text-sm font-bold !text-white transition-colors hover:bg-white hover:!text-red-600"
              >
                View details
              </button>
            </div>
          </div>
        )}

        <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
          {/* Left Column - Map & Events */}
          <div className="lg:col-span-2 space-y-6">
            {/* Real-Time Home Map */}
            <Card className="overflow-hidden border-0 shadow-lg bg-white dark:bg-slate-800 dark:border dark:border-slate-700">
              <CardHeader>
                <div className="space-y-1.5">
                  <CardTitle className="flex items-center gap-2 text-slate-800 dark:text-white">
                    <MapPin className="w-5 h-5 text-blue-600 dark:text-blue-400" />
                    Real-Time Home Map
                  </CardTitle>
                  <CardDescription className="dark:text-slate-400">
                    Live 3D view of the home.
                  </CardDescription>
                </div>
              </CardHeader>
              <CardContent className="!bg-transparent">
          {/* هنا استبدلنا الرسمة القديمة بالـ 3D View الاحترافي */}
<div className="bg-slate-900 h-[450px] flex items-center justify-center rounded-xl relative overflow-hidden border border-slate-700 shadow-inner">
  {/* استدعاء المكون اللي سويناه سوا */}
  <CyberTwinView devices={apiDevices} alerts={classificationAlertSlices} />
  
  {/* لمسة تقنية: علامة الـ Live اللي فوق الموديل */}
  <div className="absolute top-4 right-4 z-10 flex items-center gap-2 bg-black/40 backdrop-blur-md p-2 rounded-lg border border-white/10">
    <div className="w-2 h-2 bg-red-500 rounded-full animate-pulse" />
    <span className="text-[10px] text-white font-bold tracking-wider uppercase">Live 3D Node</span>
  </div>
</div>

                <div className="-mx-6 mt-4 border-t border-slate-200 px-6 py-6 dark:border-slate-700">
                  <div className="flex items-center justify-between gap-4">
                    <div className="flex min-w-0 flex-1 items-center gap-4">
                      <div
                        className={`inline-flex size-11 shrink-0 aspect-square items-center justify-center rounded-full border ${
                          hubIncidentOrCriticalTone
                            ? 'border-red-500/35 bg-red-600'
                            : hubPolicyWarningTone
                              ? 'border-amber-500/35 bg-amber-600'
                              : 'border-green-800/25 bg-green-600 dark:border-green-400/35'
                        }`}
                        title={
                          hasActiveIncidentAttack
                            ? 'Serious alert open in the system'
                            : overallStatus !== 'secure'
                              ? overallStatus === 'critical'
                                ? 'Critical issue'
                                : 'Needs attention'
                              : 'All good'
                        }
                      >
                        <Shield className="h-6 w-6 text-white" strokeWidth={2} aria-hidden />
                      </div>
                      <div className="min-w-0 flex flex-col gap-0.5">
                        <h3
                          className={`font-bold ${
                            hubIncidentOrCriticalTone
                              ? 'text-red-950 dark:text-white'
                              : hubPolicyWarningTone
                                ? 'text-amber-950 dark:text-white'
                                : 'text-slate-900 dark:text-white'
                          }`}
                        >
                          Smart Hub
                        </h3>
                        <p
                          className={`text-[11px] font-semibold uppercase tracking-wide ${
                            hubIncidentOrCriticalTone
                              ? '!text-red-700 dark:!text-red-300'
                              : hubPolicyWarningTone
                                ? 'text-amber-900 dark:text-amber-100'
                                : 'text-slate-600 dark:text-slate-400'
                          }`}
                        >
                          {hasActiveIncidentAttack
                            ? 'ATTENTION REQUIRED'
                            : overallStatus === 'critical'
                              ? 'Critical issue'
                              : hubPolicyWarningTone
                                ? 'Review suggested'
                                : 'All good'}
                        </p>
                      </div>
                    </div>
                    <div className="flex min-w-[10.5rem] shrink-0 items-center justify-end sm:min-w-[12rem]">
                      {hasUnusualActivity ? (
                        <Button
                          type="button"
                          size="sm"
                          className={`px-4 font-bold uppercase tracking-wide text-white shadow-sm ${
                            hubIncidentOrCriticalTone
                              ? 'bg-red-600 hover:bg-red-700 dark:bg-red-600 dark:hover:bg-red-500'
                              : 'bg-amber-700 hover:bg-amber-800 dark:bg-amber-700 dark:hover:bg-amber-600'
                          }`}
                          onClick={handleSmartHubThreatAction}
                        >
                          {primaryThreatDeviceResponse ? 'View threat' : 'Review security'}
                        </Button>
                      ) : (
                        <Button
                          type="button"
                          size="sm"
                          className="bg-green-600 px-4 font-bold uppercase tracking-wide text-white shadow-sm hover:bg-green-700 dark:bg-green-600 dark:hover:bg-green-500"
                          onClick={() => onViewSecurityHistory()}
                        >
                          Incident history
                        </Button>
                      )}
                    </div>
                  </div>
                </div>
              </CardContent>
            </Card>

            {/* Recent Events */}
            <Card className="border-0 shadow-lg bg-white dark:bg-slate-800 dark:border dark:border-slate-700">
              <CardHeader>
                <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between sm:gap-4">
                  <div className="space-y-1.5">
                    <CardTitle className="flex items-center gap-2 text-slate-800 dark:text-white">
                      <Clock className="w-5 h-5 text-blue-600 dark:text-blue-400" />
                      Recent Events
                    </CardTitle>
                    <CardDescription className="dark:text-slate-400">
                      {recentFeedApiAlerts.length > 0 ? (
                        <>
                          {recentFeedApiAlerts.length} alert{recentFeedApiAlerts.length === 1 ? '' : 's'}, newest first.
                        </>
                      ) : (
                        <>Latest activity</>
                      )}
                    </CardDescription>
                  </div>
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    disabled={clearingAlerts}
                    onClick={handleClearAlerts}
                    className="shrink-0 border-slate-200 hover:bg-slate-50 dark:border-slate-600 dark:hover:bg-slate-700"
                  >
                    <RotateCcw className="w-4 h-4 mr-2" />
                    {clearingAlerts ? 'Resetting…' : 'Reset demo (secure)'}
                  </Button>
                </div>
              </CardHeader>
              <CardContent>
                <div className="space-y-3">
                  {recentEvents.map((event) => (
                    <div
                      key={event.id}
                      className="flex justify-between items-center p-3 bg-slate-50 dark:bg-slate-900/50 rounded-lg hover:bg-slate-100 dark:hover:bg-slate-900 transition-colors"
                    >
                      <div className="flex items-center gap-3 min-w-0">
                        {event.type === 'critical' ? (
                          <AlertTriangle
                            className="w-4 h-4 shrink-0 text-red-600 dark:text-red-400"
                            aria-hidden
                          />
                        ) : event.type === 'warning' ? (
                          <AlertTriangle
                            className="w-4 h-4 shrink-0 text-amber-600 dark:text-amber-400"
                            aria-hidden
                          />
                        ) : event.type === 'info' ? (
                          <Activity
                            className="w-4 h-4 shrink-0 text-blue-500 dark:text-blue-400"
                            aria-hidden
                          />
                        ) : (
                          <Shield
                            className="w-4 h-4 shrink-0 text-green-600 dark:text-green-400"
                            aria-hidden
                          />
                        )}
                        <span className="text-sm text-slate-800 dark:text-white truncate">{event.message}</span>
                      </div>
                      <span className="text-sm text-slate-500 dark:text-slate-400 shrink-0 ml-2">{event.time}</span>
                    </div>
                  ))}
                </div>
              </CardContent>
            </Card>

            {/* Security Cameras */}
            <Card className="border-0 shadow-lg bg-gradient-to-br from-white to-blue-50 dark:from-slate-800 dark:to-slate-900 dark:border dark:border-slate-700">
              <CardHeader>
                <div className="flex items-center justify-between">
                  <div>
                    <CardTitle className="flex items-center gap-2 text-slate-800 dark:text-white">
                      <Video className="w-6 h-6 text-blue-600 dark:text-blue-400" />
                      Security Cameras
                    </CardTitle>
                    <CardDescription className="mt-1 dark:text-slate-400">Monitor all camera feeds</CardDescription>
                  </div>
                  <Badge variant="outline" className="bg-white/50 dark:bg-slate-800/50 dark:border-slate-600">
                    {cameras.filter(c => c.status === 'online').length}/{cameras.length} Online
                  </Badge>
                </div>
              </CardHeader>
              <CardContent>
                <div className="grid grid-cols-2 gap-4">
                  {cameras.map((camera) => {
                    const locationLine = userFacingDeviceLocation(camera.location);
                    return (
                    <div key={camera.id} className="bg-white dark:bg-slate-800 rounded-xl p-4 shadow-sm border border-slate-100 dark:border-slate-700 hover:shadow-md transition-all">
                      <div className="flex items-start justify-between mb-3">
                        <div className="flex items-center gap-2">
                          <div className={`w-10 h-10 rounded-lg flex items-center justify-center ${
                            camera.status === 'online' 
                              ? 'bg-gradient-to-br from-blue-100 to-indigo-100 dark:from-blue-950 dark:to-indigo-950' 
                              : 'bg-gradient-to-br from-slate-100 to-slate-200 dark:from-slate-700 dark:to-slate-800'
                          }`}>
                            <Camera className={`w-5 h-5 ${camera.status === 'online' ? 'text-blue-600 dark:text-blue-400' : 'text-slate-400 dark:text-slate-500'}`} />
                          </div>
                          <div>
                            <div className="text-sm text-slate-800 dark:text-white">{camera.name}</div>
                            {camera.networkIsolated ? (
                              <Badge
                                variant="outline"
                                className="mt-1 border-amber-500/70 bg-amber-500/10 text-amber-800 dark:text-amber-300 text-[10px] uppercase tracking-wide"
                              >
                                Isolated
                              </Badge>
                            ) : null}
                            {locationLine ? (
                              <p className="text-xs text-slate-500 dark:text-slate-400">
                                {locationLine}
                              </p>
                            ) : null}
                          </div>
                        </div>
                        <Badge 
                          variant={camera.status === 'online' ? 'default' : 'secondary'}
                          className={camera.status === 'online' ? 'bg-green-500 text-xs' : 'bg-slate-400 text-xs'}
                        >
                          {camera.status}
                        </Badge>
                      </div>
                    </div>
                  );
                  })}
                </div>
              </CardContent>
            </Card>

            {/* Smart Locks */}
            <Card className="border-0 shadow-lg bg-gradient-to-br from-white to-purple-50 dark:from-slate-800 dark:to-slate-900 dark:border dark:border-slate-700">
              <CardHeader>
                <div className="flex items-center justify-between">
                  <div>
                    <CardTitle className="flex items-center gap-2 text-slate-800 dark:text-white">
                      <Lock className="w-6 h-6 text-purple-600 dark:text-purple-400" />
                      Smart Locks
                    </CardTitle>
                    <CardDescription className="mt-1 dark:text-slate-400">Control your door locks remotely</CardDescription>
                  </div>
                  <Badge variant="outline" className="bg-white/50 dark:bg-slate-800/50 dark:border-slate-600">
                    {doors.filter(d => d.locked).length} Locked
                  </Badge>
                </div>
              </CardHeader>
              <CardContent>
                <div className="space-y-4">
                  {doors.map((door) => {
                    const locationLine = userFacingDeviceLocation(door.location);
                    return (
                    <div key={door.id} className="bg-white dark:bg-slate-800 rounded-xl p-4 shadow-sm border border-slate-100 dark:border-slate-700 hover:shadow-md transition-all">
                      <div className="flex items-center justify-between mb-3">
                        <div className="flex items-center gap-4">
                          <div className={`w-14 h-14 rounded-xl flex items-center justify-center ${
                            door.locked 
                              ? 'bg-gradient-to-br from-green-100 to-emerald-100 dark:from-green-950 dark:to-emerald-950' 
                              : 'bg-gradient-to-br from-red-100 to-rose-100 dark:from-red-950 dark:to-rose-950'
                          }`}>
                            {door.locked ? (
                              <Lock className="w-7 h-7 text-green-600 dark:text-green-400" />
                            ) : (
                              <Unlock className="w-7 h-7 text-red-600 dark:text-red-400" />
                            )}
                          </div>
                          <div>
                            <div className="text-slate-800 dark:text-white">{door.name}</div>
                            {door.networkIsolated ? (
                              <Badge
                                variant="outline"
                                className="mt-1 border-amber-500/70 bg-amber-500/10 text-amber-800 dark:text-amber-300 text-[10px] uppercase tracking-wide"
                              >
                                Isolated
                              </Badge>
                            ) : null}
                            {locationLine ? (
                              <p className="text-sm text-slate-500 dark:text-slate-400 flex items-center gap-1 mt-1">
                                <Home className="w-3 h-3" />
                                {locationLine}
                              </p>
                            ) : null}
                          </div>
                        </div>
                        <div className="flex items-center gap-3">
                          <Badge 
                            variant={door.locked ? 'default' : 'destructive'}
                            className={door.locked ? 'bg-green-500' : 'bg-red-500'}
                          >
                            {door.locked ? 'Locked' : 'Unlocked'}
                          </Badge>
                          <Button
                            size="default"
                            variant={door.locked ? 'outline' : 'default'}
                            onClick={() => void toggleDoorLock(door.id)}
                            disabled={togglingLockId === Number(door.id)}
                            className={door.locked 
                              ? 'border-slate-300 dark:border-slate-600 hover:bg-slate-50 dark:hover:bg-slate-700' 
                              : 'bg-gradient-to-r from-blue-500 to-indigo-600 hover:from-blue-600 hover:to-indigo-700'
                            }
                          >
                            {togglingLockId === Number(door.id) ? (
                              <Loader2 className="w-4 h-4 animate-spin" aria-hidden />
                            ) : door.locked ? (
                              <>
                                <Unlock className="w-4 h-4 mr-2" />
                                Unlock
                              </>
                            ) : (
                              <>
                                <Lock className="w-4 h-4 mr-2" />
                                Lock
                              </>
                            )}
                          </Button>
                        </div>
                      </div>
                    </div>
                  );
                  })}
                </div>
              </CardContent>
            </Card>

            {/* Motion Sensors */}
            <Card className="border-0 shadow-lg bg-gradient-to-br from-white to-orange-50 dark:from-slate-800 dark:to-slate-900 dark:border dark:border-slate-700">
              <CardHeader>
                <div className="flex items-center justify-between">
                  <div>
                    <CardTitle className="flex items-center gap-2 text-slate-800 dark:text-white">
                      <Activity className="w-6 h-6 text-orange-600 dark:text-orange-400" />
                      Motion Sensors
                    </CardTitle>
                    <CardDescription className="mt-1 dark:text-slate-400">Real-time motion detection</CardDescription>
                  </div>
                  <Badge variant="outline" className="bg-white/50 dark:bg-slate-800/50 dark:border-slate-600">
                    {sensors.filter(s => s.active).length} Active
                  </Badge>
                </div>
              </CardHeader>
              <CardContent>
                <div className="grid grid-cols-1 gap-3">
                  {sensors.map((sensor) => {
                    const locationLine = userFacingDeviceLocation(sensor.location);
                    return (
                    <div key={sensor.id} className="bg-white dark:bg-slate-800 rounded-xl p-4 shadow-sm border border-slate-100 dark:border-slate-700 hover:shadow-md transition-all">
                      <div className="flex items-center justify-between">
                        <div className="flex items-center gap-3">
                          <div className={`w-10 h-10 rounded-lg flex items-center justify-center ${
                            sensor.active 
                              ? 'bg-gradient-to-br from-orange-100 to-amber-100 dark:from-orange-950 dark:to-amber-950' 
                              : 'bg-gradient-to-br from-slate-100 to-slate-200 dark:from-slate-700 dark:to-slate-800'
                          }`}>
                            <Activity className={`w-5 h-5 ${sensor.active ? 'text-orange-600 dark:text-orange-400' : 'text-slate-400 dark:text-slate-500'}`} />
                          </div>
                          <div>
                            <div className="text-sm text-slate-800 dark:text-white">{sensor.name}</div>
                            {sensor.networkIsolated ? (
                              <Badge
                                variant="outline"
                                className="mt-1 border-amber-500/70 bg-amber-500/10 text-amber-800 dark:text-amber-300 text-[10px] uppercase tracking-wide"
                              >
                                Isolated
                              </Badge>
                            ) : null}
                            {locationLine ? (
                              <p className="text-xs text-slate-500 dark:text-slate-400">{locationLine}</p>
                            ) : null}
                          </div>
                        </div>
                        <div className="flex items-center gap-3">
                          <Badge 
                            variant={sensor.active ? 'default' : 'secondary'}
                            className={sensor.active ? 'bg-orange-500 text-xs' : 'bg-slate-300 text-xs'}
                          >
                            {sensor.active ? 'Motion' : 'Idle'}
                          </Badge>
                        </div>
                      </div>
                    </div>
                  );
                  })}
                </div>
              </CardContent>
            </Card>
          </div>

          {/* Right column — category posture & scan */}
          <div className="space-y-6">
            {/* Category posture gauges */}
            <div className="w-full max-w-full overflow-visible">
              <DeviceSecurityCategoryGaugePanel devices={apiDevices} alerts={classificationAlertSlices} />
            </div>

            <Card className="border-0 shadow-lg bg-white dark:bg-slate-800 dark:border dark:border-slate-700">
              <CardContent className="pt-6">
                <button
                  type="button"
                  disabled={scanRunning}
                  aria-busy={scanRunning}
                  onClick={() => void handleScanSystem()}
                  className="flex h-14 w-full cursor-pointer items-center justify-center gap-3 rounded-xl border border-transparent bg-transparent text-slate-900 shadow-none transition-colors hover:bg-slate-100 active:scale-[0.99] disabled:cursor-not-allowed disabled:opacity-60 disabled:active:scale-100 dark:border-transparent dark:text-white dark:hover:bg-slate-700/50"
                >
                  {scanRunning ? (
                    <Loader2 className="h-6 w-6 shrink-0 text-slate-900 animate-spin dark:text-white" aria-hidden />
                  ) : (
                    <Scan className="h-6 w-6 shrink-0 text-slate-900 dark:text-white" aria-hidden />
                  )}
                  <span className="text-sm font-bold uppercase tracking-widest text-slate-900 dark:text-white">
                    {scanRunning ? 'Scanning…' : 'Scan System'}
                  </span>
                </button>
              </CardContent>
            </Card>

            {/* Quick Stats */}
            <Card className="border-0 shadow-lg bg-white dark:bg-slate-800 dark:border dark:border-slate-700">
              <CardHeader>
                <CardTitle className="text-slate-800 dark:text-white">Quick Stats</CardTitle>
              </CardHeader>
              <CardContent className="space-y-4">
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-3">
                    <div className="w-10 h-10 bg-blue-100 dark:bg-blue-950 rounded-lg flex items-center justify-center">
                      <Camera className="w-5 h-5 text-blue-600 dark:text-blue-400" />
                    </div>
                    <span className="text-sm text-slate-700 dark:text-slate-300">Cameras Online</span>
                  </div>
                  <span className="text-slate-800 dark:text-white">
                    {cameras.filter(c => c.status === 'online').length}/{cameras.length || 0}
                  </span>
                </div>
                <Separator className="dark:bg-slate-700" />
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-3">
                    <div className="w-10 h-10 bg-purple-100 dark:bg-purple-950 rounded-lg flex items-center justify-center">
                      <Lock className="w-5 h-5 text-purple-600 dark:text-purple-400" />
                    </div>
                    <span className="text-sm text-slate-700 dark:text-slate-300">Doors Locked</span>
                  </div>
                  <span className="text-slate-800 dark:text-white">{doors.filter(d => d.locked).length}/{doors.length || 0}</span>
                </div>
                <Separator className="dark:bg-slate-700" />
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-3">
                    <div className="w-10 h-10 bg-amber-100 dark:bg-amber-950 rounded-lg flex items-center justify-center">
                      <Shield className="w-5 h-5 text-amber-700 dark:text-amber-400" />
                    </div>
                    <span className="text-sm text-slate-700 dark:text-slate-300">Devices isolated</span>
                  </div>
                  <span className="tabular-nums text-slate-800 dark:text-white">
                    {networkIsolatedExecutiveCount}/{apiDevices.length || 0}
                  </span>
                </div>
                <Separator className="dark:bg-slate-700" />
                <div className="space-y-3">
                  <div className="flex items-start justify-between gap-2">
                    <div className="flex items-start gap-3 min-w-0">
                      <div className="w-10 h-10 shrink-0 bg-orange-100 dark:bg-orange-950 rounded-lg flex items-center justify-center mt-0.5">
                        <Thermometer className="w-5 h-5 text-orange-600 dark:text-orange-400" />
                      </div>
                      <div className="min-w-0">
                        <div className="text-sm text-slate-700 dark:text-slate-300">First Floor Temperature</div>
                        {thermostat1Device != null && thermostat1Device.networkIsolated ? (
                            <Badge
                              variant="outline"
                              className="mt-1 border-amber-500/70 bg-amber-500/10 text-amber-800 dark:text-amber-300 text-[10px] uppercase tracking-wide"
                            >
                              Isolated
                            </Badge>
                          ) : null}
                      </div>
                    </div>
                    <span className="tabular-nums text-slate-800 dark:text-white shrink-0 pt-1">
                      {floorTemperatures.floor1 !== null ? `${floorTemperatures.floor1}\u202f°C` : '—'}
                    </span>
                  </div>
                  <Separator className="dark:bg-slate-700" />
                  <div className="flex items-start justify-between gap-2">
                    <div className="flex items-start gap-3 min-w-0">
                      <div className="w-10 h-10 shrink-0 bg-amber-100 dark:bg-amber-950 rounded-lg flex items-center justify-center mt-0.5">
                        <Thermometer className="w-5 h-5 text-amber-600 dark:text-amber-400" />
                      </div>
                      <div className="min-w-0">
                        <div className="text-sm text-slate-700 dark:text-slate-300">Second Floor Temperature</div>
                        {thermostat2Device != null && thermostat2Device.networkIsolated ? (
                            <Badge
                              variant="outline"
                              className="mt-1 border-amber-500/70 bg-amber-500/10 text-amber-800 dark:text-amber-300 text-[10px] uppercase tracking-wide"
                            >
                              Isolated
                            </Badge>
                          ) : null}
                      </div>
                    </div>
                    <span className="tabular-nums text-slate-800 dark:text-white shrink-0 pt-1">
                      {floorTemperatures.floor2 !== null ? `${floorTemperatures.floor2}\u202f°C` : '—'}
                    </span>
                  </div>
                </div>
              </CardContent>
            </Card>
          </div>
        </div>
      </div>

      {scanRunning ? (
        <div
          className="fixed inset-0 z-[200] flex items-center justify-center bg-slate-950/75 backdrop-blur-sm px-4"
          role="status"
          aria-live="polite"
          aria-label="Security scan in progress"
        >
          <div className="w-full max-w-md rounded-2xl border border-slate-200/90 bg-white p-8 shadow-2xl dark:border-slate-600 dark:bg-slate-900">
            <div className="mb-6 flex items-center gap-3 border-b border-slate-200 pb-5 dark:border-slate-700">
              <div className="flex h-11 w-11 items-center justify-center rounded-xl bg-slate-900 dark:bg-slate-100">
                <Scan className="h-6 w-6 text-white dark:text-slate-900" aria-hidden />
              </div>
              <div>
                <p className="font-mono text-[10px] font-bold uppercase tracking-[0.2em] text-slate-500 dark:text-slate-400">
                  Security check
                </p>
                <h2 className="text-lg font-semibold tracking-tight text-slate-900 dark:text-white">
                  Scan in progress
                </h2>
              </div>
            </div>
            <ol className="space-y-4">
              {SCAN_PROGRESS_STEPS.map((step, idx) => {
                const complete = idx < scanStepIndex;
                const active = idx === scanStepIndex;
                return (
                  <li key={step} className="flex gap-3">
                    <span className="mt-0.5 shrink-0">
                      {complete ? (
                        <CheckCircle2 className="size-5 text-emerald-600 dark:text-emerald-400" aria-hidden />
                      ) : active ? (
                        <Loader2 className="size-5 animate-spin text-sky-600 dark:text-sky-400" aria-hidden />
                      ) : (
                        <CircleDot className="size-5 text-slate-300 dark:text-slate-600" aria-hidden />
                      )}
                    </span>
                    <span
                      className={`text-sm leading-snug ${
                        active
                          ? 'font-semibold text-slate-900 dark:text-white'
                          : complete
                            ? 'text-slate-600 dark:text-slate-300'
                            : 'text-slate-400 dark:text-slate-500'
                      }`}
                    >
                      {step}
                    </span>
                  </li>
                );
              })}
            </ol>
            <p className="mt-6 text-xs leading-relaxed text-slate-500 dark:text-slate-400">
              Same data as the dashboard, refreshed from the server.
            </p>
          </div>
        </div>
      ) : null}

      <Dialog open={scanGapModalOpen} onOpenChange={setScanGapModalOpen}>
        <DialogContent className="max-h-[min(90vh,40rem)] overflow-y-auto border-slate-200 bg-white p-0 shadow-2xl sm:max-w-lg dark:border-slate-700 dark:bg-slate-900">
          {scanGapResult ? (
            <>
              <div className="border-b border-slate-200 bg-slate-50/90 px-6 py-5 dark:border-slate-700 dark:bg-slate-950/80">
                <DialogHeader className="space-y-1 text-left">
                  <div className="flex flex-wrap items-center gap-2">
                    <Badge className="bg-slate-900 text-[10px] font-bold uppercase tracking-widest text-white dark:bg-white dark:text-slate-900">
                      Scan results
                    </Badge>
                    <span className="text-xs font-semibold text-slate-600 dark:text-slate-300">
                      Overall score {scanGapResult.score}%
                    </span>
                  </div>
                  <DialogTitle className="text-xl leading-tight text-slate-900 dark:text-white">
                    Security scan
                  </DialogTitle>
                  <DialogDescription className="text-sm text-slate-600 dark:text-slate-400">
                    Live hub data below. The green section is an ideal reference, not your current status.
                  </DialogDescription>
                  <p className="text-xs text-slate-500 dark:text-slate-400">Scan time: {scanGapResult.snapshotLabel}</p>
                </DialogHeader>
              </div>
              <div className="space-y-5 px-6 py-5">
                <section>
                  <h3 className="mb-2 text-[11px] font-bold uppercase tracking-wider text-green-700 dark:text-green-400">
                    Benchmark
                  </h3>
                  <p className="rounded-lg border border-green-200 bg-green-50 px-3 py-3 text-sm leading-relaxed text-slate-800 dark:border-green-900 dark:bg-green-950/30 dark:text-slate-200">
                    {scanGapResult.baseline}
                  </p>
                </section>
                <section>
                  <h3
                    className={`mb-2 text-[11px] font-bold uppercase tracking-wider ${
                      scanGapResult.currentStateReassuring
                        ? 'text-green-700 dark:text-green-400'
                        : 'text-amber-800 dark:text-amber-400'
                    }`}
                  >
                    Current
                  </h3>
                  <ul
                    className={`space-y-2 rounded-lg border px-3 py-3 ${
                      scanGapResult.currentStateReassuring
                        ? 'border-green-200 bg-green-50 dark:border-green-900 dark:bg-green-950/30'
                        : 'border-amber-200/70 bg-amber-50/40 dark:border-amber-900/50 dark:bg-amber-950/25'
                    }`}
                  >
                    {scanGapResult.currentLines.map((line, idx) => (
                      <li
                        key={`${idx}-${line.slice(0, 120)}`}
                        className="flex gap-2 text-sm text-slate-800 dark:text-slate-200"
                      >
                        {scanGapResult.currentStateReassuring ? (
                          <CheckCircle2
                            className="mt-0.5 size-4 shrink-0 text-green-600 dark:text-green-400"
                            strokeWidth={2.25}
                            aria-hidden
                          />
                        ) : (
                          <AlertTriangle
                            className="mt-0.5 size-4 shrink-0 text-amber-600 dark:text-amber-400"
                            aria-hidden
                          />
                        )}
                        <span>{line}</span>
                      </li>
                    ))}
                  </ul>
                </section>
                <section>
                  <h3 className="mb-2 text-[11px] font-bold uppercase tracking-wider text-sky-800 dark:text-sky-400">
                    Score
                  </h3>
                  <div className="rounded-lg border border-sky-200 bg-sky-50/70 px-3 py-3 dark:border-sky-900/50 dark:bg-sky-950/30">
                    <p className="text-sm leading-relaxed text-slate-800 dark:text-slate-200 whitespace-pre-line">
                      {scanGapResult.action}
                    </p>
                    <p className="mt-3 text-sm leading-relaxed text-slate-700 dark:text-slate-300">
                      {scanGapResult.postureConclusion}
                    </p>
                  </div>
                </section>
              </div>
              <DialogFooter className="flex-col gap-2 border-t border-slate-200 bg-slate-50/80 px-6 py-4 sm:flex-row sm:justify-end dark:border-slate-700 dark:bg-slate-950/50">
                <Button variant="outline" type="button" onClick={() => setScanGapModalOpen(false)}>
                  Close
                </Button>
                <Button
                  type="button"
                  className="bg-slate-900 text-white hover:bg-slate-800 dark:bg-white dark:text-slate-900 dark:hover:bg-slate-200"
                  onClick={() => {
                    setScanGapModalOpen(false);
                    onViewSecurityHistory();
                  }}
                >
                  Incident history
                </Button>
              </DialogFooter>
            </>
          ) : (
            <>
              <DialogHeader>
                <DialogTitle>No scan results</DialogTitle>
              </DialogHeader>
              <DialogFooter>
                <Button type="button" onClick={() => setScanGapModalOpen(false)}>
                  Close
                </Button>
              </DialogFooter>
            </>
          )}
        </DialogContent>
      </Dialog>
    </div>
  );
}
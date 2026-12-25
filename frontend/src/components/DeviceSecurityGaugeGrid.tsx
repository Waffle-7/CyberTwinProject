import * as TooltipPrimitive from '@radix-ui/react-tooltip'
import type { CSSProperties } from 'react'
import {
  DEVICE_CATEGORY_BY_ID,
  WHITELISTED_DEVICE_IDS,
} from '@/lib/constants'
import { Camera, Home, Radio, Shield, Thermometer, type LucideIcon } from 'lucide-react'
import { gaugeTooltipBaselineLine } from '@/lib/baselineFeatureInsights'
import {
  aggregateCategoryGaugeScore,
  categoryHasActiveIncidentAttack,
  classifyDeviceForCategoryGauge,
  classifyDeviceGaugeScore,
  gaugePenaltyBreakdown,
  snapshotHasOpenActiveIncident,
  type ClassificationAlertSlice,
  type ClassificationDeviceSnapshot,
  type DeviceClassification,
  placeholderSnapshot,
} from '@/lib/securityClassification'
import {
  CATEGORY_LABEL,
  WHITELIST_CATEGORY_ORDER,
  deviceDisplayName,
  type WhitelistDeviceCategory,
} from '@/lib/deviceRegistry'
import { cn } from './ui/utils'
import { Card, CardContent } from './ui/card'
import { useTheme } from './ThemeProvider'

/** Headers / gauges — geometric cyber headline. */
const FONT_CYBER = '"Orbitron", ui-sans-serif, sans-serif'
/** Report body — readable tech UI. */
const FONT_REPORT = '"Rajdhani", ui-sans-serif, system-ui, sans-serif'

interface GridDeviceLike {
  id: string
  canonicalId: string
  name: string
  status: 'online' | 'offline'
  securityStatus: string
  firmwareVersion?: string
  firmwareStatus?: 'updated' | 'outdated' | 'critical'
  locked?: boolean
}

interface Props {
  devices: GridDeviceLike[]
  alerts: ClassificationAlertSlice[]
}

type MemberRow = {
  cid: string
  displayName: string
  score: number
  cls: DeviceClassification
  snapshot: ClassificationDeviceSnapshot
}

type ScoreBand = 'green' | 'amber' | 'red'

/** Neon / rich accents — warning band leans yellow (not brown‑amber). */
const NEON_DARK = {
  /** Emerald‑600 — clear “safe green” on dark glass (less mint/teal wash). */
  emerald: '#059669',
  /** Yellow‑500 — saturated arc / stroke in light + dark. */
  amber: '#eab308',
  /** Deep red (red‑600)—reads as real red on dark glass, not pink/salmon. */
  red: '#dc2626',
} as const

/** Ring + shared warning stroke (matches `NEON_DARK.amber`). */
const AMBER_STROKE = NEON_DARK.amber

const NEON_LIGHT_LABEL = {
  red: '#b91c1c',
  /** Amber‑600 — readable on white, still clearly yellow‑gold. */
  amber: '#ca8a04',
  green: '#047857',
} as const

/** Green ≥90 nominal, amber 51–89 warning, red ≤50 critical. Drives ring stroke + tooltip glow/border. */
function scoreBand(score: number): ScoreBand {
  const s = Math.min(100, Math.max(0, score))
  if (s <= 50) return 'red'
  if (s >= 90) return 'green'
  return 'amber'
}

/** Ring stroke colors + label tint; amber shifts for light-mode contrast on pale cards. */
function paletteFromScore(score: number, isDarkMode: boolean): {
  band: ScoreBand
  stroke: string
  labelHex: string
  borderGlow: string
} {
  const band = scoreBand(score)
  if (!isDarkMode) {
    switch (band) {
      case 'red':
        return {
          band,
          stroke: NEON_DARK.red,
          labelHex: NEON_LIGHT_LABEL.red,
          borderGlow: 'rgba(220,38,38,0.28)',
        }
      case 'amber':
        return {
          band,
          stroke: AMBER_STROKE,
          labelHex: NEON_LIGHT_LABEL.amber,
          borderGlow: 'rgba(234,179,8,0.36)',
        }
      default:
        return {
          band,
          stroke: NEON_DARK.emerald,
          labelHex: NEON_LIGHT_LABEL.green,
          borderGlow: 'rgba(5,150,105,0.32)',
        }
    }
  }
  switch (band) {
    case 'red':
      return {
        band,
        stroke: NEON_DARK.red,
        labelHex: '#ef4444',
        borderGlow: 'rgba(220,38,38,0.22)',
      }
    case 'amber':
      return {
        band,
        stroke: NEON_DARK.amber,
        labelHex: '#facc15',
        borderGlow: 'rgba(234,179,8,0.28)',
      }
    default:
      return {
        band,
        stroke: NEON_DARK.emerald,
        labelHex: '#34d399',
        borderGlow: 'rgba(5,150,105,0.22)',
      }
  }
}

/** Muted arcs + typography on category tiles (matches calm Physical Status styling). Tooltip still uses `paletteFromScore`. */
function gaugeCardVisuals(
  score: number,
  isDarkMode: boolean,
): {
  band: ScoreBand
  ringStroke: string
  ringTrack: string
  labelHex: string
  percentHex: string
} {
  const band = scoreBand(score)
  if (!isDarkMode) {
    switch (band) {
      case 'red':
        return {
          band,
          ringStroke: '#dc2626',
          ringTrack: 'rgba(148,163,184,0.22)',
          labelHex: '#9f1239',
          percentHex: '#be123c',
        }
      case 'amber':
        return {
          band,
          ringStroke: AMBER_STROKE,
          ringTrack: 'rgba(148,163,184,0.22)',
          labelHex: NEON_LIGHT_LABEL.amber,
          percentHex: '#eab308',
        }
      default:
        return {
          band,
          ringStroke: '#059669',
          ringTrack: 'rgba(148,163,184,0.22)',
          labelHex: '#047857',
          percentHex: '#059669',
        }
    }
  }
  switch (band) {
    case 'red':
      return {
        band,
        ringStroke: '#dc2626',
        ringTrack: 'rgba(148,163,184,0.18)',
        labelHex: '#ef4444',
        percentHex: '#ef4444',
      }
    case 'amber':
      return {
        band,
        ringStroke: AMBER_STROKE,
        ringTrack: 'rgba(148,163,184,0.22)',
        labelHex: '#facc15',
        percentHex: '#fde047',
      }
    default:
      return {
        band,
        ringStroke: '#059669',
        ringTrack: 'rgba(148,163,184,0.18)',
        labelHex: '#10b981',
        percentHex: '#34d399',
      }
  }
}

/** No DB-backed devices in category — neutral chrome (avoid implying 0% posture). */
function paletteUnavailable(isDarkMode: boolean): ReturnType<typeof paletteFromScore> {
  const muted = isDarkMode ? '#94a3b8' : '#64748b'
  return {
    band: 'green',
    stroke: muted,
    labelHex: muted,
    borderGlow: 'rgba(148,163,184,0.12)',
  }
}

/** Full muted ring track when category has no posture data. */
function gaugeCardVisualsUnavailable(isDarkMode: boolean): ReturnType<typeof gaugeCardVisuals> {
  const track = isDarkMode ? 'rgba(148,163,184,0.22)' : 'rgba(148,163,184,0.26)'
  const muted = isDarkMode ? '#94a3b8' : '#64748b'
  return {
    band: 'green',
    ringStroke: track,
    ringTrack: track,
    labelHex: muted,
    percentHex: muted,
  }
}

const VB = 52
const STROKE_W = 1.65

const CATEGORY_LUCIDE: Record<WhitelistDeviceCategory, LucideIcon> = {
  cameras: Camera,
  sensors: Radio,
  access: Shield,
  climate: Thermometer,
  living: Home,
}

/** Thin arc — no blur or glow layers. */
function CategoryRingGauge({
  score,
  ringStroke,
  ringTrack,
}: {
  score: number
  ringStroke: string
  ringTrack: string
}) {
  const vb = VB
  const rr = vb * 0.405
  const c = 2 * Math.PI * rr
  const pct = Math.min(100, Math.max(0, score)) / 100
  const arc = c * pct

  return (
    <svg
      width={vb}
      height={vb}
      viewBox={`0 0 ${vb} ${vb}`}
      className="mx-auto shrink-0 overflow-visible"
      aria-hidden
    >
      <g transform={`rotate(-90 ${vb / 2} ${vb / 2})`}>
        <circle
          cx={vb / 2}
          cy={vb / 2}
          r={rr}
          fill="none"
          stroke={ringTrack}
          strokeWidth={STROKE_W}
        />
        <circle
          cx={vb / 2}
          cy={vb / 2}
          r={rr}
          fill="none"
          stroke={ringStroke}
          strokeWidth={STROKE_W}
          strokeLinecap="round"
          strokeDasharray={`${arc} ${c}`}
        />
      </g>
    </svg>
  )
}

function clampGaugePct(n: number): number {
  return Math.max(0, Math.min(100, Math.round(n)))
}

/** Sensors ring: resolved MQTT incidents drop gauge penalties — member scores snap back to nominal green. */
function sensorsCategoryAggregateGaugeScore(
  snapshots: ClassificationDeviceSnapshot[],
  alerts: ClassificationAlertSlice[],
): number | null {
  const registered = snapshots.filter((s) => s.id !== '')
  if (registered.length === 0) return null
  let sum = 0
  for (const s of registered) {
    sum += snapshotHasOpenActiveIncident(s, alerts) ? classifyDeviceGaugeScore(s, alerts) : 100
  }
  return clampGaugePct(sum / registered.length)
}

function toSnapshot(device: GridDeviceLike | undefined, canonicalId: string): ClassificationDeviceSnapshot {
  if (!device) {
    return { ...placeholderSnapshot(canonicalId, deviceDisplayName(canonicalId, canonicalId)) }
  }
  const n = Number.parseInt(device.id, 10)
  return {
    id: device.id,
    numericDbId: Number.isNaN(n) ? null : n,
    canonicalId: device.canonicalId,
    name: device.name,
    status: device.status,
    securityStatus: device.securityStatus,
    firmwareVersion: device.firmwareVersion,
    firmwareStatus: device.firmwareStatus,
    locked: device.locked,
  }
}

function idsInCategory(cat: WhitelistDeviceCategory): string[] {
  return WHITELISTED_DEVICE_IDS.filter((cid) => DEVICE_CATEGORY_BY_ID[cid] === cat)
}

/** Short summary when several devices share the same tooltip risk line. */
function analysisSummaryUnified(riskLine: string, flaggedCount: number): string {
  const body = riskLine.replace(/^Risk:\s*/i, '').replace(/\.$/, '').trim()
  return flaggedCount > 1 ? `Summary: same note on ${flaggedCount} devices — ${body}.` : `Summary: ${body}.`
}

/** Match Physical Status card: frosted pane + subtle border + rounded-xl (~12px) + shadow-lg lift. */
const CATEGORY_CARD_SHADOW_LIGHT =
  '0 10px 15px -3px rgba(0,0,0,0.1), 0 4px 6px -4px rgba(0,0,0,0.1)'
const CATEGORY_CARD_SHADOW_DARK =
  '0 10px 15px -3px rgba(0,0,0,0.35), 0 4px 6px -4px rgba(0,0,0,0.22)'

function categoryGlassStyle(isDarkMode: boolean): CSSProperties {
  if (isDarkMode) {
    return {
      backgroundColor: 'rgba(30, 41, 59, 0.72)',
      borderRadius: '0.75rem',
      border: '1px solid rgb(51 65 85)',
      backdropFilter: 'blur(20px) saturate(1.15)',
      WebkitBackdropFilter: 'blur(20px) saturate(1.15)',
      boxShadow: CATEGORY_CARD_SHADOW_DARK,
    }
  }
  return {
    backgroundColor: 'rgba(255, 255, 255, 0.7)',
    borderRadius: '0.75rem',
    border: '1px solid #e5e7eb',
    backdropFilter: 'blur(20px) saturate(1.1)',
    WebkitBackdropFilter: 'blur(20px) saturate(1.1)',
    boxShadow: CATEGORY_CARD_SHADOW_LIGHT,
  }
}

/** Hover tooltips match the same transparent language (no outline). */
function tooltipGlassStyle(isDarkMode: boolean): CSSProperties {
  if (isDarkMode) {
    return {
      backgroundColor: 'rgba(0,0,0,0.22)',
      borderRadius: 12,
      border: 'none',
      backdropFilter: 'blur(26px) saturate(1.2)',
      WebkitBackdropFilter: 'blur(26px) saturate(1.2)',
      boxShadow: '0 14px 48px rgba(0,0,0,0.4)',
      maxWidth: 'min(20rem, calc(100vw - 2rem))',
    }
  }
  return {
    backgroundColor: 'rgba(255,255,255,0.28)',
    borderRadius: 12,
    border: 'none',
    backdropFilter: 'blur(42px) saturate(1.25)',
    WebkitBackdropFilter: 'blur(42px) saturate(1.25)',
    boxShadow: '0 12px 40px rgba(15,23,42,0.09)',
    maxWidth: 'min(20rem, calc(100vw - 2rem))',
  }
}

function CategoryTooltipReport({
  category,
  categoryLabel,
  accent,
  displayRows,
  categoryAggregateKnown,
  isDarkMode,
  alerts,
}: {
  category: WhitelistDeviceCategory
  categoryLabel: string
  accent: ReturnType<typeof paletteFromScore>
  displayRows: MemberRow[]
  categoryAggregateKnown: boolean
  isDarkMode: boolean
  alerts: ClassificationAlertSlice[]
}) {
  const CategoryIcon = CATEGORY_LUCIDE[category]

  const rowsWithRisk = displayRows.map((row) => ({
    ...row,
    line: Number.isFinite(row.cls.score)
      ? gaugeTooltipBaselineLine(row.snapshot, alerts, row.cls)
      : null,
  }))

  const nonNullLines = rowsWithRisk.map((r) => r.line).filter((x): x is string => x != null)
  const uniqueRisks = [...new Set(nonNullLines)]
  const sharedRisk = uniqueRisks.length === 1 ? uniqueRisks[0] : null
  const mixedRisk = uniqueRisks.length > 1
  const flaggedCount = nonNullLines.length

  return (
    <div
      className={cn(
        'flex w-full min-w-[15rem] max-w-[min(21rem,calc(100vw-2rem))] flex-col gap-5',
        isDarkMode ? 'text-neutral-100' : 'text-slate-900',
      )}
      style={{ fontFamily: FONT_REPORT }}
    >
      <div
        className={cn('shrink-0 border-b pb-8', isDarkMode ? 'border-white/[0.1]' : 'border-slate-200/70')}
      >
        <p
          className={cn(
            'text-[9px] font-semibold uppercase leading-snug tracking-[0.26em]',
            isDarkMode ? 'text-white' : 'text-slate-700',
          )}
          style={{ fontFamily: FONT_CYBER }}
        >
          Category note
        </p>
        <div className="mt-10 flex items-center gap-2.5">
          <CategoryIcon
            className="h-4 w-4 shrink-0 opacity-95"
            strokeWidth={2.25}
            aria-hidden
            style={{ color: accent.labelHex }}
          />
          <p
            className="min-w-0 text-[10px] font-bold uppercase leading-snug tracking-[0.18em]"
            style={{ fontFamily: FONT_CYBER, color: accent.labelHex }}
          >
            {categoryLabel}
          </p>
        </div>
      </div>

      {!categoryAggregateKnown ? (
        <p
          className={cn(
            'rounded-md px-2 py-1.5 text-center text-[11px] font-medium leading-snug',
            isDarkMode ? 'bg-white/[0.06] text-neutral-300' : 'bg-slate-900/[0.04] text-slate-600',
          )}
        >
          Scores not available yet — turn on IoT simulators or wait until these devices appear in the API.
        </p>
      ) : null}

      {displayRows.length > 0 ? (
        <>
          <ul className="max-h-[min(17rem,calc(100vh-11rem))] space-y-2.5 overflow-y-auto overscroll-contain leading-relaxed">
            {rowsWithRisk.map(({ cid, displayName, cls }) => {
              const showPct = Number.isFinite(cls.score)
              const pct = showPct ? Math.round(cls.score) : null
              return (
                <li key={cid} className="flex items-baseline gap-2">
                  <span
                    className={cn(
                      'shrink-0 text-[12px] font-bold leading-none',
                      isDarkMode ? 'text-yellow-300' : 'text-yellow-600',
                    )}
                  >
                    ·
                  </span>
                  <span
                    className={cn(
                      'text-[11.5px] font-semibold tracking-[0.01em]',
                      isDarkMode ? 'text-white/92' : 'text-slate-800',
                    )}
                  >
                    <span className="font-bold">{displayName}</span>
                    <span className={isDarkMode ? 'text-white/40' : 'text-slate-400'}>{' — '}</span>
                    <span
                      className={cn(
                        'font-semibold tabular-nums',
                        isDarkMode ? 'text-yellow-200' : 'text-slate-900',
                      )}
                    >
                      {showPct ? `${pct}%` : '—'}
                    </span>
                  </span>
                </li>
              )
            })}
          </ul>

          {categoryAggregateKnown && displayRows.length > 0 ? (
            <div
              className={cn(
                (sharedRisk || mixedRisk || flaggedCount === 0) &&
                  cn('mt-2 border-t pt-7', isDarkMode ? 'border-white/[0.09]' : 'border-slate-200'),
              )}
            >
              {sharedRisk ? (
                <p
                  className={cn(
                    'text-[11.5px] font-semibold leading-relaxed tracking-wide',
                    isDarkMode ? 'text-yellow-300' : 'text-yellow-700',
                  )}
                  style={isDarkMode ? { textShadow: '0 0 28px rgba(250,204,21,0.33)' } : undefined}
                >
                  {analysisSummaryUnified(sharedRisk, flaggedCount)}
                </p>
              ) : mixedRisk ? (
                <p
                  className={cn(
                    'text-[11.5px] font-semibold leading-relaxed tracking-wide',
                    isDarkMode ? 'text-yellow-300' : 'text-yellow-700',
                  )}
                  style={isDarkMode ? { textShadow: '0 0 28px rgba(250,204,21,0.33)' } : undefined}
                >
                  Summary: devices here have different issues — check each line above.
                </p>
              ) : flaggedCount === 0 ? (
                <p
                  className={cn(
                    'text-[11px] font-medium leading-relaxed',
                    isDarkMode ? 'text-white/70' : 'text-slate-600',
                  )}
                >
                  {category === 'living'
                    ? 'Comfort & media devices in this home (TV, speakers, vacuum, etc.). Thermostats stay under Climate.'
                    : 'Summary: nothing extra to add — scores look normal for the listed devices.'}
                </p>
              ) : null}
            </div>
          ) : null}
        </>
      ) : null}
    </div>
  )
}

export function DeviceSecurityCategoryGaugePanel({ devices, alerts }: Props) {
  const { theme } = useTheme()
  const isDarkMode = theme === 'dark'
  const byCanonical = new Map(devices.map((d) => [d.canonicalId.toLowerCase(), d]))
  const order = [...WHITELIST_CATEGORY_ORDER]

  return (
    <TooltipPrimitive.Provider delayDuration={200} skipDelayDuration={260}>
      <div
        className="isolate grid w-full max-w-full grid-cols-2 gap-4 overflow-visible [grid-auto-rows:max-content]"
        style={{ fontFamily: FONT_REPORT }}
      >
        {order.map((cat) => {
          const cidList = idsInCategory(cat)

          const snapshots: ClassificationDeviceSnapshot[] = cidList.map((cidRaw) => {
            const device = byCanonical.get(cidRaw.toLowerCase())
            return toSnapshot(device, cidRaw)
          })

          const membersFull: MemberRow[] = snapshots.map((snap, idx) => {
            const cidRaw = cidList[idx]!
            const device = byCanonical.get(cidRaw.toLowerCase())
            const displayName = device?.name ?? deviceDisplayName(cidRaw, cidRaw)
            const cls = classifyDeviceForCategoryGauge(snap, alerts)
            const gaugeScore =
              cat === 'sensors' && snap.id !== '' && !snapshotHasOpenActiveIncident(snap, alerts)
                ? 100
                : cls.score
            return {
              cid: cidRaw,
              displayName,
              score: gaugeScore,
              cls: { ...cls, score: gaugeScore },
              snapshot: snap,
            }
          })

          const aggregateScore =
            cat === 'sensors'
              ? sensorsCategoryAggregateGaugeScore(snapshots, alerts)
              : aggregateCategoryGaugeScore(snapshots, alerts)
          const categoryGaugeKnown = aggregateScore !== null
          const forceActiveIncidentPalette = categoryGaugeKnown && categoryHasActiveIncidentAttack(snapshots, alerts)
          /** Any registered node with open-alert-driven gauge tier — colors the ring even when category mean ≥ 90%. */
          const categoryHasAlertGaugePenalty =
            cat === 'sensors'
              ? snapshots.some((s) => s.id !== '' && snapshotHasOpenActiveIncident(s, alerts))
              : snapshots.some((s) => {
                  if (s.id === '') return false
                  const bd = gaugePenaltyBreakdown(s, alerts)
                  return bd != null && bd.alertTier > 0
                })
          /** Stroke + tint: incidents first; otherwise warn if some member carries DB/MQTT alert penalty. */
          const incidentVisual =
            categoryGaugeKnown && (forceActiveIncidentPalette || categoryHasAlertGaugePenalty)
          const paletteScoreForBand = incidentVisual ? 0 : aggregateScore ?? 0

          const ringScore = categoryGaugeKnown ? aggregateScore : 0
          const posturePalette = categoryGaugeKnown
            ? paletteFromScore(paletteScoreForBand, isDarkMode)
            : paletteUnavailable(isDarkMode)
          const cardLook = categoryGaugeKnown
            ? gaugeCardVisuals(paletteScoreForBand, isDarkMode)
            : gaugeCardVisualsUnavailable(isDarkMode)
          const label = CATEGORY_LABEL[cat]
          const CategoryCardIcon = CATEGORY_LUCIDE[cat]

          const livingFullWidth = cat === 'living'

          return (
            <div
              key={cat}
              className={cn('min-w-0 w-full max-w-full', livingFullWidth && 'col-span-2')}
              style={livingFullWidth ? { gridColumn: '1 / -1' } : undefined}
            >
              <div className="h-32 w-full">
                <TooltipPrimitive.Root>
                  <TooltipPrimitive.Trigger asChild>
                    <button
                      type="button"
                      aria-label={
                        categoryGaugeKnown
                          ? `${label}, category score ${Math.round(aggregateScore!)} percent.${
                              incidentVisual
                                ? ' Active alerts or incidents are affecting nodes in this category.'
                                : ''
                            }`
                          : `${label}, category data unavailable, no registry posture.`
                      }
                      className={cn(
                        'flex h-full w-full rounded-xl text-left outline-none transition-shadow duration-200 ease-out',
                        'focus-visible:ring-2 focus-visible:ring-cyan-400/35 focus-visible:ring-offset-2 focus-visible:ring-offset-transparent',
                      )}
                    >
                      <Card
                        className={cn(
                          'flex h-full min-h-0 w-full flex-col gap-0 overflow-hidden bg-transparent p-0 shadow-none',
                          'transition-[box-shadow,filter] duration-200 ease-out rounded-xl',
                        )}
                        style={categoryGlassStyle(isDarkMode)}
                      >
                        <CardContent
                          className={cn(
                            'flex min-h-0 flex-1 flex-col items-center justify-center gap-1.5 !p-0 px-2 py-2 pt-3 [&:last-child]:pb-2',
                            livingFullWidth && 'px-4',
                          )}
                        >
                          <CategoryRingGauge
                            score={ringScore}
                            ringStroke={cardLook.ringStroke}
                            ringTrack={cardLook.ringTrack}
                          />
                          <span className="flex flex-col items-center gap-1 text-center">
                            <span className="flex items-center justify-center gap-1">
                              <CategoryCardIcon
                                className={cn('shrink-0 opacity-95', livingFullWidth ? 'size-3' : 'size-2.5')}
                                strokeWidth={2.25}
                                aria-hidden
                                style={{ color: cardLook.labelHex }}
                              />
                              <span
                                className={cn(
                                  'font-bold uppercase leading-tight',
                                  livingFullWidth
                                    ? 'text-[9px] tracking-[0.2em] sm:text-[10px]'
                                    : 'text-[8px] tracking-[0.18em]',
                                )}
                                style={{ fontFamily: FONT_CYBER, color: cardLook.labelHex }}
                              >
                                {label}
                              </span>
                            </span>
                            <span
                              className={cn(
                                'font-bold leading-none tracking-tight',
                                categoryGaugeKnown ? 'tabular-nums' : 'text-center',
                                livingFullWidth ? 'text-base sm:text-lg' : 'text-sm',
                              )}
                              style={{ fontFamily: FONT_CYBER, color: cardLook.percentHex }}
                            >
                              {categoryGaugeKnown ? (
                                `${Math.round(aggregateScore!)}%`
                              ) : (
                                <span className="mx-auto block max-w-[7rem] text-[8px] font-bold uppercase leading-tight tracking-wider">
                                  Data unavailable
                                </span>
                              )}
                            </span>
                          </span>
                        </CardContent>
                      </Card>
                    </button>
                  </TooltipPrimitive.Trigger>
                  <TooltipPrimitive.Portal>
                    <TooltipPrimitive.Content
                      side="bottom"
                      align="center"
                      alignOffset={0}
                      sideOffset={10}
                      collisionPadding={72}
                      avoidCollisions
                      style={tooltipGlassStyle(isDarkMode)}
                      className={cn(
                        'z-[100] origin-[var(--radix-tooltip-content-transform-origin)]',
                        '!rounded-[12px] px-8 pb-8 pt-10',
                        isDarkMode ? 'text-neutral-100' : 'text-slate-900',
                        'duration-300 ease-out will-change-opacity will-change-transform',
                        'data-[state=delayed-open]:animate-in data-[state=delayed-open]:fade-in-0 data-[state=delayed-open]:zoom-in-[0.99]',
                        'data-[state=delayed-open]:slide-in-from-top-2 data-[state=delayed-open]:duration-300',
                        'data-[state=instant-open]:animate-in data-[state=instant-open]:fade-in-0 data-[state=instant-open]:zoom-in-[0.99]',
                        'data-[state=instant-open]:slide-in-from-top-2 data-[state=instant-open]:duration-300',
                        'data-[state=closed]:animate-out data-[state=closed]:fade-out-0 data-[state=closed]:zoom-out-[0.99]',
                        'data-[state=closed]:duration-150 motion-reduce:data-[state=delayed-open]:animate-none',
                      )}
                    >
                      <CategoryTooltipReport
                        category={cat}
                        categoryLabel={label}
                        accent={posturePalette}
                        displayRows={membersFull}
                        categoryAggregateKnown={categoryGaugeKnown}
                        isDarkMode={isDarkMode}
                        alerts={alerts}
                      />
                    </TooltipPrimitive.Content>
                  </TooltipPrimitive.Portal>
                </TooltipPrimitive.Root>
              </div>
            </div>
          )
        })}
      </div>
    </TooltipPrimitive.Provider>
  )
}

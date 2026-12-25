import { useCallback, useEffect, useMemo, useState } from 'react';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from './ui/card';
import { Button } from './ui/button';
import { Badge } from './ui/badge';
import { ArrowLeft, Loader2, RotateCcw, Shield } from 'lucide-react';
import { ThemeToggle } from './ThemeToggle';
import { toast } from 'sonner';
import { alertService, demoService, deviceService, type AlertResponse, type DeviceResponse } from '@/services';
import { canonicalDeviceId, deviceDisplayName } from '@/lib/deviceRegistry';
import {
  classificationAlertSuggestsActiveIncidentPattern,
  isSmokeDetectorExecutiveExcluded,
  securityIncidentHeadline,
} from '@/lib/securityClassification';

interface SecurityHistoryPageProps {
  onBack: () => void;
  /** Matches navigation source (dashboard vs device management). */
  backLabel?: string;
}

function isRoutineMotionRow(source: string | undefined, type: string | undefined, message?: string): boolean {
  const src = (source ?? '').toLowerCase();
  const ty = (type ?? '').toLowerCase();
  if (src !== 'mqtt_bridge' || ty !== 'motion') return false;
  const m = (message ?? '').trim().toLowerCase();
  /** Incident-style motion (simulator bridge) must stay visible in History; drop only benign telemetry lines. */
  if (m.startsWith('motion attack incident')) return false;
  /** Glass break uses the same mqtt `motion` alert type — keep rows visible like perimeter incidents. */
  if (m.includes('sensor.glass')) return false;
  return true;
}

function alertTimeLabel(iso?: string | null): string {
  if (iso == null || iso === '') return '—';
  const d = Date.parse(iso);
  if (Number.isNaN(d)) return '—';
  return new Date(d).toLocaleString(undefined, {
    month: 'short',
    day: 'numeric',
    hour: 'numeric',
    minute: '2-digit',
  });
}

function historyGroupKey(a: AlertResponse): string {
  if (a.device_id != null) return `d:${a.device_id}`;
  return `solo:${a.id}`;
}

function sliceForPattern(a: AlertResponse, dev: DeviceResponse | undefined) {
  return {
    deviceId: a.device_id ?? null,
    canonicalDeviceId: dev?.name ?? null,
    type: a.type,
    severity: a.severity,
    message: a.message,
    status: a.status,
    source: a.source,
  };
}

function worstSeverityLabel(alerts: AlertResponse[]): string {
  const rank = (s: string) => {
    const x = s.toLowerCase();
    if (x === 'critical') return 0;
    if (x === 'high' || x === 'alert') return 1;
    if (x === 'medium' || x === 'warning') return 2;
    if (x === 'low') return 3;
    return 4;
  };
  let best = 99;
  let label = '—';
  for (const a of alerts) {
    const r = rank(a.severity ?? '');
    if (r < best) {
      best = r;
      label = a.severity ?? '—';
    }
  }
  return label;
}

/** Show a card only while there is something actionable: open rows or device still quarantined. */
function groupNeedsHistorySurface(alerts: AlertResponse[], device: DeviceResponse | undefined): boolean {
  const anyOpen = alerts.some((x) => (x.status ?? 'open').toLowerCase() === 'open');
  if (anyOpen) return true;
  if (device?.is_network_isolated === true) return true;
  return false;
}

function mitigationForGroup(alerts: AlertResponse[], device: DeviceResponse | undefined): string {
  const anyOpen = alerts.some((x) => (x.status ?? 'open').toLowerCase() === 'open');
  const anyIncident = alerts.some((x) =>
    classificationAlertSuggestsActiveIncidentPattern(sliceForPattern(x, device)),
  );
  if (!anyOpen) {
    if (device?.is_network_isolated === true) {
      return 'Incident closed in the alert feed — device still quarantined (blocked from normal home traffic).';
    }
    return 'Closed.';
  }
  if (!anyIncident) {
    return 'Open notice — see the dashboard.';
  }
  if (device?.is_network_isolated === true) {
    return 'Quarantined: blocked from normal home network traffic.';
  }
  return 'Open security issue — not quarantined. Check Device Management.';
}

export function SecurityHistoryPage({ onBack, backLabel = 'Back to Dashboard' }: SecurityHistoryPageProps) {
  const [loading, setLoading] = useState(true);
  const [resetting, setResetting] = useState(false);
  const [alerts, setAlerts] = useState<AlertResponse[]>([]);
  const [devices, setDevices] = useState<DeviceResponse[]>([]);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const [alRes, devRes] = await Promise.all([alertService.getAll(), deviceService.getAll()]);
      setAlerts(Array.isArray(alRes.data) ? alRes.data : []);
      setDevices(Array.isArray(devRes.data) ? devRes.data : []);
    } catch (e) {
      console.error(e);
      toast.error('Could not load security history.', { duration: 5000 });
      setAlerts([]);
      setDevices([]);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const handleResetDemo = useCallback(async () => {
    setResetting(true);
    try {
      const { data } = await demoService.resetSecurityState();
      toast.success(`Cleared ${data.alerts_deleted} alert(s), reset ${data.devices_reset} device(s).`, {
        duration: 4000,
      });
      await load();
    } catch (e) {
      console.error(e);
      toast.error('Reset failed. Sign in as admin or analyst, or check the server.', { duration: 5000 });
    } finally {
      setResetting(false);
    }
  }, [load]);

  const deviceById = useMemo(() => {
    const m = new Map<number, DeviceResponse>();
    for (const d of devices) m.set(d.id, d);
    return m;
  }, [devices]);

  const filteredRows = useMemo(() => {
    const rows = alerts.filter((a) => {
      if (isRoutineMotionRow(a.source, a.type, a.message)) return false;
      const dev = a.device_id != null ? deviceById.get(a.device_id) : undefined;
      // Demo smoke-binary channel — excluded from dashboard posture; keep attack lab to 5 devices.
      if (isSmokeDetectorExecutiveExcluded(sliceForPattern(a, dev))) return false;
      return true;
    });
    return [...rows].sort((a, b) => {
      const ta = a.created_at != null ? Date.parse(a.created_at) : 0;
      const tb = b.created_at != null ? Date.parse(b.created_at) : 0;
      if (tb !== ta) return tb - ta;
      return b.id - a.id;
    });
  }, [alerts, deviceById]);

  /** One card per device so duplicate alerts do not flood the page. */
  const groupedHistory = useMemo(() => {
    const byKey = new Map<string, AlertResponse[]>();
    for (const a of filteredRows) {
      const k = historyGroupKey(a);
      if (!byKey.has(k)) byKey.set(k, []);
      byKey.get(k)!.push(a);
    }
    const groups = [...byKey.values()].map((group) => {
      const sorted = [...group].sort((a, b) => {
        const ta = a.created_at != null ? Date.parse(a.created_at) : 0;
        const tb = b.created_at != null ? Date.parse(b.created_at) : 0;
        return tb - ta;
      });
      return sorted;
    });
    groups.sort((ga, gb) => {
      const ta = Math.max(...ga.map((x) => (x.created_at ? Date.parse(x.created_at) : 0)));
      const tb = Math.max(...gb.map((x) => (x.created_at ? Date.parse(x.created_at) : 0)));
      return tb - ta;
    });
    return groups;
  }, [filteredRows]);

  const visibleGroupedHistory = useMemo(() => {
    return groupedHistory.filter((group) => {
      const primary = group[0]!;
      const dev = primary.device_id != null ? deviceById.get(primary.device_id) : undefined;
      return groupNeedsHistorySurface(group, dev);
    });
  }, [groupedHistory, deviceById]);

  const summary = useMemo(() => {
    const openAttackKeys = new Set<string>();
    for (const a of filteredRows) {
      const dev = a.device_id != null ? deviceById.get(a.device_id) : undefined;
      const slice = sliceForPattern(a, dev);
      if (
        (a.status ?? 'open').toLowerCase() === 'open' &&
        classificationAlertSuggestsActiveIncidentPattern(slice)
      ) {
        openAttackKeys.add(historyGroupKey(a));
      }
    }
    const isolated = devices.filter((d) => d.is_network_isolated === true).length;
    const visibleEventCount = visibleGroupedHistory.reduce((n, g) => n + g.length, 0);
    return {
      /** Distinct devices (or unassigned rows) with an open attack-style alert */
      openIncidentGroups: openAttackKeys.size,
      isolatedDevices: isolated,
      totalRows: filteredRows.length,
      visibleRows: visibleEventCount,
      cardsShown: visibleGroupedHistory.length,
    };
  }, [filteredRows, deviceById, devices, visibleGroupedHistory]);

  return (
    <div className="min-h-screen bg-gradient-to-br from-slate-50 via-blue-50 to-indigo-50 dark:from-slate-900 dark:via-slate-800 dark:to-slate-900 transition-colors duration-300 p-6">
      <div className="mx-auto max-w-4xl">
        <div className="mb-6 flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-2">
            <Button
              variant="ghost"
              onClick={onBack}
              className="text-blue-600 hover:text-blue-700 hover:bg-blue-50 dark:text-blue-400 dark:hover:bg-slate-700 dark:hover:text-blue-300"
            >
              <ArrowLeft className="mr-2 h-4 w-4" />
              {backLabel}
            </Button>
            <ThemeToggle />
            <Button
              type="button"
              variant="outline"
              size="sm"
              disabled={resetting || loading}
              onClick={() => void handleResetDemo()}
              className="border-slate-300 dark:border-slate-600"
            >
              <RotateCcw className="mr-2 h-4 w-4" aria-hidden />
              {resetting ? 'Resetting…' : 'Reset demo (secure)'}
            </Button>
          </div>
        </div>

        <Card className="border-0 shadow-lg dark:border dark:border-slate-700">
          <CardHeader>
            <div className="flex flex-wrap items-start gap-3">
              <div className="rounded-lg bg-slate-900 p-2 text-white dark:bg-white dark:text-slate-900">
                <Shield className="h-6 w-6" strokeWidth={2} aria-hidden />
              </div>
              <div className="min-w-0 flex-1 space-y-1">
                <CardTitle className="text-slate-800 dark:text-white">Security & incident history</CardTitle>
                <CardDescription className="dark:text-slate-400">
                  One summary per device while an incident is <span className="font-semibold">open</span> or the device
                  is still <span className="font-semibold">quarantined</span>. Fully resolved devices (closed alerts, not
                  isolated) are omitted here. The orange badge counts devices with open attack-style alerts. Quarantined
                  means the hub blocked that device from normal network use. Use{' '}
                  <span className="font-semibold">Reset demo (secure)</span> to clear alerts (admin or analyst).
                </CardDescription>
              </div>
            </div>
          </CardHeader>
          <CardContent className="space-y-6">
            {loading ? (
              <div className="flex items-center gap-2 text-sm text-slate-600 dark:text-slate-400">
                <Loader2 className="h-4 w-4 animate-spin" aria-hidden />
                Loading…
              </div>
            ) : (
              <>
                <div className="flex flex-wrap gap-2">
                  <Badge
                    variant="outline"
                    className={
                      summary.openIncidentGroups > 0
                        ? 'border-amber-400 bg-amber-50 text-amber-900 dark:border-amber-700 dark:bg-amber-950 dark:text-amber-100'
                        : 'border-green-400 bg-green-50 text-green-900 dark:border-green-900 dark:bg-green-950 dark:text-green-100'
                    }
                  >
                    {summary.openIncidentGroups > 0
                      ? `Open incidents: ${summary.openIncidentGroups} device${summary.openIncidentGroups === 1 ? '' : 's'}`
                      : 'No open incidents'}
                  </Badge>
                  {summary.isolatedDevices > 0 ? (
                    <Badge
                      variant="outline"
                      className="border-sky-400 bg-sky-50 text-slate-800 dark:border-slate-600 dark:bg-slate-800 dark:text-slate-200"
                    >
                      Quarantined (network isolated): {summary.isolatedDevices}
                    </Badge>
                  ) : null}
                  {summary.visibleRows > 0 && summary.visibleRows > summary.cardsShown ? (
                    <Badge variant="outline" className="dark:border-slate-600 dark:text-slate-300">
                      {summary.visibleRows} events combined into {summary.cardsShown} summaries
                    </Badge>
                  ) : summary.visibleRows > 0 ? (
                    <Badge variant="outline" className="dark:border-slate-600 dark:text-slate-300">
                      {summary.visibleRows} {summary.visibleRows === 1 ? 'event' : 'events'}
                    </Badge>
                  ) : null}
                </div>

                {filteredRows.length === 0 ? (
                  <p className="text-sm leading-relaxed text-slate-600 dark:text-slate-400">No events.</p>
                ) : visibleGroupedHistory.length === 0 ? (
                  <p className="text-sm leading-relaxed text-slate-600 dark:text-slate-400">
                    No open incidents and no quarantined devices. Resolved alert history is hidden for clean devices.
                  </p>
                ) : (
                  <ul className="space-y-4">
                    {visibleGroupedHistory.map((group) => {
                      const primary = group[0]!;
                      const dev = primary.device_id != null ? deviceById.get(primary.device_id) : undefined;
                      const cid = dev != null ? canonicalDeviceId(dev.name) : '';
                      const devLabel =
                        dev != null
                          ? deviceDisplayName(cid, dev.name)
                          : primary.device_id != null
                            ? `Device #${primary.device_id}`
                            : 'Hub-wide notice';
                      const headlines: string[] = [];
                      for (const x of group) {
                        const h = securityIncidentHeadline(x.message);
                        if (h && !headlines.includes(h)) headlines.push(h);
                      }
                      const title =
                        headlines.length > 0 ? headlines.join('; ') : 'Security notice';
                      const anyOpen = group.some((x) => (x.status ?? 'open').toLowerCase() === 'open');
                      const times = group
                        .map((x) => x.created_at)
                        .filter((t): t is string => t != null && t !== '')
                        .map((t) => Date.parse(t))
                        .filter((n) => !Number.isNaN(n));
                      const tMin = times.length ? Math.min(...times) : NaN;
                      const tMax = times.length ? Math.max(...times) : NaN;
                      const timeLabel =
                        times.length === 0
                          ? '—'
                          : tMax - tMin < 60_000
                            ? alertTimeLabel(new Date(tMin).toISOString())
                            : `${alertTimeLabel(new Date(tMin).toISOString())} – ${alertTimeLabel(new Date(tMax).toISOString())}`;
                      const sev = worstSeverityLabel(group);
                      const n = group.length;

                      return (
                        <li
                          key={`${historyGroupKey(primary)}-${group.map((x) => x.id).join('-')}`}
                          className="rounded-lg border border-slate-200 bg-white/80 px-4 py-3 dark:border-slate-700 dark:bg-slate-900/50"
                        >
                          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-100 pb-2 dark:border-slate-800">
                            <span className="font-semibold text-slate-900 dark:text-white">{devLabel}</span>
                            <div className="flex flex-wrap items-center gap-2">
                              <Badge
                                variant="outline"
                                className={
                                  anyOpen
                                    ? 'border-amber-500 text-amber-800 dark:border-amber-600 dark:text-amber-200'
                                    : 'border-slate-400 text-slate-600 dark:border-slate-500 dark:text-slate-300'
                                }
                              >
                                {anyOpen ? 'Needs review' : 'Closed'}
                              </Badge>
                              <span className="text-xs text-slate-500 dark:text-slate-400">{timeLabel}</span>
                            </div>
                          </div>
                          <p className="mt-2 text-sm font-medium text-slate-800 dark:text-slate-100">{title}</p>
                          <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
                            Priority: {sev}
                            {n > 1 ? ` · ${n} events` : null}
                          </p>
                          <p className="mt-3 text-sm leading-relaxed text-sky-900 dark:text-sky-200">
                            {mitigationForGroup(group, dev)}
                          </p>
                          <details className="mt-3 text-xs text-slate-500 dark:text-slate-400">
                            <summary className="cursor-pointer select-none text-slate-600 hover:text-slate-800 dark:text-slate-400 dark:hover:text-slate-200">
                              Details ({n})
                            </summary>
                            <ul className="mt-2 space-y-2 border-t border-slate-200 pt-2 font-mono dark:border-slate-700">
                              {group.map((x) => (
                                <li key={x.id} className="break-words">
                                  {x.message}
                                </li>
                              ))}
                            </ul>
                          </details>
                        </li>
                      );
                    })}
                  </ul>
                )}
              </>
            )}
          </CardContent>
        </Card>
      </div>
    </div>
  );
}

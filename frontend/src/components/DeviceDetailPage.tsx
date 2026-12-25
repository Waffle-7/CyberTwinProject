import { useState, useEffect } from 'react';
import { Card, CardContent, CardHeader, CardTitle } from './ui/card';
import { Button } from './ui/button';
import { Alert, AlertDescription } from './ui/alert';
import { ScrollArea } from './ui/scroll-area';
import {
  ArrowLeft,
  RefreshCw,
  Power,
  WifiOff,
  ShieldCheck,
} from 'lucide-react';
import { toast } from 'sonner';
import { ThemeToggle } from './ThemeToggle';
import type { DeviceResponse } from '@/services';
import { authService, deviceService } from '@/services';
import { isAxiosError } from 'axios';

const FALLBACK = 'N/A';

function formatDetailFirmware(v: string | null | undefined): string {
  if (v == null || String(v).trim() === '') return FALLBACK;
  const t = String(v).trim();
  return t.startsWith('v') ? t : `v${t}`;
}

interface DeviceDetailPageProps {
  onBack: () => void;
  detailSeed?: DeviceResponse | null;
  backLabel?: string;
}

export function DeviceDetailPage({
  onBack,
  detailSeed = null,
  backLabel = 'Back to Vulnerabilities',
}: DeviceDetailPageProps) {
  const [isUpdating, setIsUpdating] = useState(false);
  const [isFixed, setIsFixed] = useState(false);
  const [sessionRole, setSessionRole] = useState<string | null>(null);
  const [sessionLoaded, setSessionLoaded] = useState(false);
  const [networkIsolated, setNetworkIsolated] = useState(false);
  const [networkBusy, setNetworkBusy] = useState(false);
  const [ackBusy, setAckBusy] = useState(false);

  const deviceId = detailSeed?.id ?? null;

  useEffect(() => {
    setNetworkIsolated(detailSeed?.is_network_isolated === true);
  }, [detailSeed?.id, detailSeed?.is_network_isolated]);

  useEffect(() => {
    let cancelled = false;
    (async () => {
      try {
        const { data } = await authService.me();
        if (!cancelled) setSessionRole(data.role);
      } catch {
        if (!cancelled) setSessionRole(null);
      } finally {
        if (!cancelled) setSessionLoaded(true);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, []);

  const canNetworkIsolate =
    sessionRole === 'admin' || sessionRole === 'responder_network';
  const canContainmentAck =
    sessionRole === 'admin' || sessionRole === 'responder_contain';

  const seedTitle = detailSeed
    ? `${detailSeed?.name ?? FALLBACK} - Details & Fix`
    : 'Smart Lock - Details & Fix';
  const seedUsername = detailSeed?.device_username?.trim() || FALLBACK;
  const seedMac =
    detailSeed?.mac_address != null && String(detailSeed?.mac_address).trim() !== ''
      ? String(detailSeed.mac_address).trim()
      : FALLBACK;
  const seedFirmware = formatDetailFirmware(detailSeed?.firmware_version);
  const seedModel = detailSeed ? (detailSeed?.type?.trim() || FALLBACK) : 'SecureLock 3000';

  const deviceLogs = [
    { time: '10:45 AM', message: 'Connection attempt failed (Unknown IP)', type: 'warning' },
    { time: '10:43 AM', message: 'CRITICAL: Tamper sensor tripped for 5 seconds.', type: 'critical' },
    { time: '09:12 AM', message: 'Device rebooted successfully.', type: 'info' },
    { time: 'Yesterday', message: 'Firmware check initiated. Vulnerability found.', type: 'info' },
    { time: '2 days ago', message: 'Lock state changed to Locked.', type: 'info' },
  ];

  const handleUpdate = () => {
    setIsUpdating(true);

    setTimeout(() => {
      setIsUpdating(false);
      setIsFixed(true);
      toast.success('Firmware Update Complete! Vulnerability resolved.');
    }, 2000);
  };

  const handleNetworkIsolate = async () => {
    if (deviceId == null) {
      toast.error('No device loaded — open this page from device management.');
      return;
    }
    if (!canNetworkIsolate) {
      toast.error('Your account cannot change network isolation (needs admin or responder_network).');
      return;
    }
    const next = !networkIsolated;
    setNetworkBusy(true);
    try {
      const { data } = await deviceService.setNetworkIsolated(deviceId, next);
      setNetworkIsolated(data.is_network_isolated === true);
      toast.success(
        next ? 'Device marked as network-isolated in CyberTwin.' : 'Network isolation cleared for this device.',
      );
    } catch (err) {
      const msg = isAxiosError(err) && err.response?.status === 403
        ? 'Not permitted — sign in as admin or responder_network.'
        : err instanceof Error
          ? err.message
          : 'Request failed.';
      toast.error('Could not update isolation', { description: msg });
    } finally {
      setNetworkBusy(false);
    }
  };

  const handleContainmentAck = async () => {
    if (deviceId == null) {
      toast.error('No device loaded — open this page from device management.');
      return;
    }
    if (!canContainmentAck) {
      toast.error('Your account cannot acknowledge containment (needs admin or responder_contain).');
      return;
    }
    setAckBusy(true);
    try {
      await deviceService.ackIncidentContainment(deviceId);
      toast.success('Containment step recorded in the audit log.');
    } catch (err) {
      const msg = isAxiosError(err) && err.response?.status === 403
        ? 'Not permitted — sign in as admin or responder_contain.'
        : err instanceof Error
          ? err.message
          : 'Request failed.';
      toast.error('Could not record containment acknowledgement', { description: msg });
    } finally {
      setAckBusy(false);
    }
  };

  const handleReboot = () => {
    toast.info('Reboot signal sent to Smart Lock.');
  };

  const handleCheckUpdate = () => {
    toast.warning('Firmware re-checked. Update is still required.');
  };

  return (
    <div className="min-h-screen bg-gradient-to-br from-slate-50 via-blue-50 to-indigo-50 dark:from-slate-900 dark:via-slate-800 dark:to-slate-900 transition-colors duration-300 p-6">
      <div className="max-w-7xl mx-auto">
        <div className="mb-6 flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-2">
            <Button
              variant="ghost"
              onClick={onBack}
              className="text-blue-600 dark:text-blue-400 hover:text-blue-700 dark:hover:text-blue-300 hover:bg-blue-50 dark:hover:bg-slate-700"
            >
              <ArrowLeft className="w-4 h-4 mr-2" />
              {backLabel}
            </Button>
          </div>
          <ThemeToggle />
        </div>

        <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
          {/* Left Column: Device Info & Log */}
          <div className="lg:col-span-2 space-y-6">
            {/* Device Details Card */}
            <Card className="border-0 shadow-lg bg-white dark:bg-slate-800 dark:border dark:border-slate-700">
              <CardHeader>
                <CardTitle className="text-2xl text-slate-800 dark:text-white">{seedTitle}</CardTitle>
              </CardHeader>
              <CardContent>
                <div className="grid grid-cols-2 gap-6 pb-6 border-b border-slate-200 dark:border-slate-700 mb-6">
                  <div>
                    <p className="text-sm text-slate-500 dark:text-slate-400 mb-1">Device Model</p>
                    <p className="text-slate-800 dark:text-slate-200">{seedModel}</p>
                  </div>
                  <div>
                    <p className="text-sm text-slate-500 dark:text-slate-400 mb-1">
                      {detailSeed ? 'MAC Address' : 'IP Address'}
                    </p>
                    <p className="text-slate-800 dark:text-slate-200 font-mono">
                      {detailSeed ? seedMac : '192.168.1.15'}
                    </p>
                  </div>
                  <div>
                    <p className="text-sm text-slate-500 dark:text-slate-400 mb-1">Device Username</p>
                    <p className="text-slate-800 dark:text-slate-200 font-mono">{seedUsername}</p>
                  </div>
                  <div>
                    <p className="text-sm text-slate-500 dark:text-slate-400 mb-1">Current Firmware</p>
                    <p className={isFixed ? 'text-green-600 dark:text-green-400' : 'text-red-600 dark:text-red-400'}>
                      {isFixed ? 'v1.3.1 (Secure)' : detailSeed ? `${seedFirmware} (Vulnerable)` : 'v1.2 (Vulnerable)'}
                    </p>
                  </div>
                  <div>
                    <p className="text-sm text-slate-500 dark:text-slate-400 mb-1">Recommended Firmware</p>
                    <p className="text-green-600 dark:text-green-400">v1.3.1 (Latest)</p>
                  </div>
                </div>

                {/* Fix Action Card */}
                <Alert className="border-0 shadow-md bg-gradient-to-r from-red-50 to-orange-50 dark:from-red-950/30 dark:to-orange-950/30">
                  <AlertDescription>
                    <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
                      <div>
                        <p className="text-lg text-red-700 dark:text-red-400 mb-1">
                          CRITICAL: Outdated Firmware
                        </p>
                        <p className="text-sm text-red-600 dark:text-red-400">
                          Update required to prevent unauthorized remote access.
                        </p>
                      </div>
                      <Button
                        onClick={handleUpdate}
                        disabled={isUpdating || isFixed}
                        className={
                          isUpdating
                            ? 'bg-slate-500 cursor-not-allowed'
                            : isFixed
                            ? 'bg-green-600 hover:bg-green-700'
                            : 'bg-green-600 hover:bg-green-700'
                        }
                      >
                        {isUpdating ? (
                          <>
                            <RefreshCw className="w-4 h-4 mr-2 animate-spin" />
                            Updating... Please wait (2s)
                          </>
                        ) : isFixed ? (
                          'Update Complete'
                        ) : (
                          'Run Firmware Update'
                        )}
                      </Button>
                    </div>
                  </AlertDescription>
                </Alert>
              </CardContent>
            </Card>

            {/* Device Log */}
            <Card className="border-0 shadow-lg bg-white dark:bg-slate-800 dark:border dark:border-slate-700">
              <CardHeader>
                <CardTitle className="text-slate-800 dark:text-white">Device Security Log</CardTitle>
              </CardHeader>
              <CardContent>
                <ScrollArea className="h-40">
                  <div className="space-y-3 text-sm pr-4">
                    {deviceLogs.map((log, index) => (
                      <div
                        key={index}
                        className={`${
                          log.type === 'critical'
                            ? 'text-red-600 dark:text-red-400'
                            : log.type === 'warning'
                            ? 'text-amber-600 dark:text-amber-400'
                            : 'text-slate-800 dark:text-slate-200'
                        }`}
                      >
                        {log.time}: {log.message}
                      </div>
                    ))}
                  </div>
                </ScrollArea>
              </CardContent>
            </Card>
          </div>

          {/* Right Column: Device Controls */}
          <div className="space-y-6">
            <Card className="border-0 shadow-lg bg-white dark:bg-slate-800 dark:border dark:border-slate-700">
              <CardHeader>
                <CardTitle className="text-slate-800 dark:text-white">Device Controls</CardTitle>
              </CardHeader>
              <CardContent className="space-y-3">
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  {!sessionLoaded
                    ? 'Loading permissions…'
                    : !canNetworkIsolate && !canContainmentAck
                      ? 'Incident response actions require role admin, responder_network, or responder_contain.'
                      : null}
                </p>
                <Button
                  onClick={() => void handleNetworkIsolate()}
                  disabled={
                    !sessionLoaded ||
                    deviceId == null ||
                    !canNetworkIsolate ||
                    networkBusy
                  }
                  className="w-full justify-start bg-orange-600 hover:bg-orange-700"
                >
                  <WifiOff className="w-5 h-5 mr-2" />
                  {networkBusy
                    ? 'Updating…'
                    : networkIsolated
                      ? 'Restore network access'
                      : 'Network isolate'}
                </Button>
                <Button
                  onClick={() => void handleContainmentAck()}
                  disabled={
                    !sessionLoaded ||
                    deviceId == null ||
                    !canContainmentAck ||
                    ackBusy
                  }
                  variant="secondary"
                  className="w-full justify-start dark:bg-slate-700 dark:hover:bg-slate-600"
                >
                  <ShieldCheck className="w-5 h-5 mr-2" />
                  {ackBusy ? 'Recording…' : 'Acknowledge containment'}
                </Button>
                <Button
                  onClick={handleReboot}
                  variant="outline"
                  className="w-full justify-start border-slate-300 dark:border-slate-600 hover:bg-slate-50 dark:hover:bg-slate-700"
                >
                  <Power className="w-5 h-5 mr-2" />
                  Reboot Device
                </Button>
                <Button
                  onClick={handleCheckUpdate}
                  variant="outline"
                  className="w-full justify-start border-slate-300 dark:border-slate-600 hover:bg-slate-50 dark:hover:bg-slate-700"
                >
                  <RefreshCw className="w-5 h-5 mr-2" />
                  Check for Update
                </Button>
              </CardContent>
            </Card>
          </div>
        </div>
      </div>
    </div>
  );
}

import { useCallback, useEffect, useMemo, useState } from 'react';
import { Card, CardContent, CardHeader, CardTitle } from './ui/card';
import { Button } from './ui/button';
import { Badge } from './ui/badge';
import { Input } from './ui/input';
import { Label } from './ui/label';
import { Separator } from './ui/separator';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from './ui/table';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from './ui/dialog';
import {
  AlertDialog,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogHeader,
  AlertDialogTitle,
} from './ui/alert-dialog';
import {
  ArrowLeft,
  CheckCircle2,
  Eye,
  EyeOff,
  KeyRound,
  Lock,
  RefreshCw,
  Shield,
  XCircle,
} from 'lucide-react';
import { toast } from 'sonner';
import { ThemeToggle } from './ThemeToggle';
import {
  deviceService,
  formatDeviceCredentialApiError,
  generateStrongPassword,
  updateDeviceCredentials,
  validateDeviceCredentialForm,
  buildDeviceCredentialPayload,
  type DeviceCredentialFieldKey,
  type DeviceResponse,
} from '@/services';
import { canonicalDeviceId, deviceDisplayName, isWhitelistedDeviceId } from '@/lib/deviceRegistry';
import { cn } from './ui/utils';

const UI_DEFAULT_SECURITY = 'healthy';
const FALLBACK = 'N/A';

interface DeviceManagementPageProps {
  onBack: () => void;
  onViewDetail: (deviceId: string, seed?: DeviceResponse) => void;
  /** Security & incident history (quarantine summaries, MQTT incidents). */
  onViewIncidentHistory: () => void;
  onNavigateToPasswordChange: (device: DeviceResponse) => void;
}

function normalizeSecurity(raw: string | null | undefined): string {
  const s = (raw ?? UI_DEFAULT_SECURITY).trim().toLowerCase();
  return s || UI_DEFAULT_SECURITY;
}

/**
 * Healthy / routine rotation → compact modal with same API as full page.
 * Vulnerable, anomaly, warning, alert, critical → guided full-page flow.
 */
function requiresHardenedPasswordFlow(raw: string | null | undefined): boolean {
  const s = normalizeSecurity(raw);
  if (s === 'healthy' || s === 'online') return false;
  return (
    s === 'vulnerable' ||
    s === 'anomaly' ||
    s === 'warning' ||
    s === 'alert' ||
    s === 'critical'
  );
}

function tableFirmwareDisplay(raw: string | null | undefined): string {
  if (raw == null || String(raw).trim() === '') return FALLBACK;
  const t = String(raw).trim();
  return t.startsWith('v') ? t : `v${t}`;
}

function displayMac(raw: string | null | undefined): string {
  if (raw == null || String(raw).trim() === '') return FALLBACK;
  return String(raw).trim();
}

function isAlertLikeSecurity(security: string): boolean {
  const s = normalizeSecurity(security);
  return s === 'alert' || s === 'critical';
}

function getSecurityStatusBadge(securityStatusRaw: string | null | undefined) {
  const key = normalizeSecurity(securityStatusRaw);
  if (key === 'healthy' || key === 'online') {
    const label = key === 'online' ? 'Online' : 'Healthy';
    return <Badge className="bg-green-500">{label}</Badge>;
  }
  if (key === 'warning') {
    return (
      <Badge className="bg-amber-500 text-amber-950 dark:text-amber-950">Warning</Badge>
    );
  }
  if (key === 'alert' || key === 'critical') {
    const label = key === 'critical' ? 'Critical' : 'Alert';
    return <Badge className="bg-red-500">{label}</Badge>;
  }
  return <Badge className="bg-slate-500 capitalize">{key}</Badge>;
}

/** STATUS column: `security_status` + bridge-driven `is_network_isolated` after attacks. */
function getDeviceTableStatusBadge(device: DeviceResponse | null | undefined) {
  const key = normalizeSecurity(device?.security_status);
  if (
    key === 'critical' ||
    key === 'alert' ||
    key === 'warning' ||
    key === 'vulnerable' ||
    key === 'anomaly'
  ) {
    return getSecurityStatusBadge(device?.security_status);
  }
  if (device?.is_network_isolated === true) {
    return (
      <Badge
        title="Twin containment after attack telemetry — open Incident response for history & remediation"
        className="bg-red-600 text-white hover:bg-red-600 dark:bg-red-700"
      >
        Contained
      </Badge>
    );
  }
  return getSecurityStatusBadge(device?.security_status);
}

export function DeviceManagementPage({
  onBack,
  onViewDetail,
  onViewIncidentHistory,
  onNavigateToPasswordChange,
}: DeviceManagementPageProps) {
  const [devices, setDevices] = useState<DeviceResponse[]>([]);
  const [loading, setLoading] = useState(true);
  const [detailsDevice, setDetailsDevice] = useState<DeviceResponse | null>(null);
  const [detailsOpen, setDetailsOpen] = useState(false);

  const [healthyPwdOpen, setHealthyPwdOpen] = useState(false);
  const [riskPwdOpen, setRiskPwdOpen] = useState(false);

  const [credCurrent, setCredCurrent] = useState('');
  const [credNewUsername, setCredNewUsername] = useState('');
  const [credNew, setCredNew] = useState('');
  const [credConfirm, setCredConfirm] = useState('');
  const [showCur, setShowCur] = useState(false);
  const [showNew, setShowNew] = useState(false);
  const [showConf, setShowConf] = useState(false);
  const [fieldErrors, setFieldErrors] = useState<Partial<Record<DeviceCredentialFieldKey, string>>>({});
  const [pwdBusy, setPwdBusy] = useState(false);

  useEffect(() => {
    console.log('Devices from API:', devices);
  }, [devices]);

  const loadDevices = useCallback(async () => {
    setLoading(true);
    try {
      const res = await deviceService.getAll();
      const payload = res?.data;
      const arr = Array.isArray(payload) ? payload : [];
      setDevices(arr.filter((d) => isWhitelistedDeviceId(canonicalDeviceId(d.name))));
    } catch {
      toast.error('Could not load devices.');
      setDevices([]);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadDevices();
  }, [loadDevices]);

  const resetHealthyForm = useCallback(() => {
    setCredCurrent('');
    setCredNewUsername('');
    setCredNew('');
    setCredConfirm('');
    setFieldErrors({});
    setShowCur(false);
    setShowNew(false);
    setShowConf(false);
  }, []);

  const closeAuxiliaryDialogs = useCallback(() => {
    setHealthyPwdOpen(false);
    setRiskPwdOpen(false);
    resetHealthyForm();
  }, [resetHealthyForm]);

  const openDetails = (device: DeviceResponse) => {
    setDetailsDevice(device);
    setDetailsOpen(true);
  };

  const setDetailsOpenSafe = (open: boolean) => {
    setDetailsOpen(open);
    if (!open) {
      closeAuxiliaryDialogs();
    }
  };

  const handleResetPasswordClick = () => {
    if (!detailsDevice) return;
    if (requiresHardenedPasswordFlow(detailsDevice.security_status)) {
      setRiskPwdOpen(true);
    } else {
      resetHealthyForm();
      setCredNewUsername(detailsDevice.device_username ?? '');
      setHealthyPwdOpen(true);
    }
  };

  const handleRiskContinue = () => {
    if (!detailsDevice) return;
    onNavigateToPasswordChange(detailsDevice);
    setRiskPwdOpen(false);
    setDetailsOpen(false);
    setDetailsDevice(null);
  };

  const clearFieldError = (key: DeviceCredentialFieldKey) => {
    setFieldErrors((prev) => {
      const next = { ...prev };
      delete next[key];
      return next;
    });
  };

  const modalValidation = useMemo(
    () =>
      validateDeviceCredentialForm(
        {
          currentPassword: credCurrent,
          newDeviceUsername: credNewUsername,
          newPassword: credNew,
          confirmPassword: credConfirm,
        },
        { previousDeviceUsername: detailsDevice?.device_username ?? '' },
      ),
    [credCurrent, credNewUsername, credNew, credConfirm, detailsDevice?.device_username],
  );

  const usernameChanging =
    credNewUsername.trim() !== (detailsDevice?.device_username ?? '').trim();
  const wantsPassword = credNew.length > 0 || credConfirm.length > 0;

  const passwordRequirements = useMemo(
    () => [
      { met: credNew.length >= 8, text: 'At least 8 characters' },
      {
        met: /[a-z]/.test(credNew) && /[A-Z]/.test(credNew),
        text: 'Uppercase and lowercase letters',
      },
      { met: /\d/.test(credNew), text: 'At least one number' },
      { met: /[^A-Za-z0-9\s]/.test(credNew), text: 'At least one special character' },
    ],
    [credNew],
  );

  const allChecklistMetHealthy = useMemo(
    () => passwordRequirements.every((r) => r.met),
    [passwordRequirements],
  );

  const handleHealthySubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!detailsDevice) return;
    if (!allChecklistMetHealthy && wantsPassword) {
      toast.error('Complete every checklist item before continuing.');
      return;
    }
    if (!modalValidation.ok) {
      setFieldErrors(modalValidation.errors);
      toast.error('Check the form', { description: 'Meet all requirements before saving.' });
      return;
    }
    setFieldErrors({});
    setPwdBusy(true);
    try {
      const payload = buildDeviceCredentialPayload(
        {
          currentPassword: credCurrent,
          newDeviceUsername: credNewUsername,
          newPassword: credNew,
          confirmPassword: credConfirm,
        },
        detailsDevice.device_username ?? '',
      );
      const updated = await updateDeviceCredentials(detailsDevice.id, payload);
      toast.success('Device login updated', {
        description: `${deviceDisplayName(detailsDevice.name, 'Device')} credentials saved to the server.`,
      });
      setHealthyPwdOpen(false);
      resetHealthyForm();
      setDetailsDevice((prev) => (prev && prev.id === updated.id ? updated : prev));
      void loadDevices();
    } catch (err) {
      toast.error('Could not update password', {
        description: formatDeviceCredentialApiError(err),
      });
    } finally {
      setPwdBusy(false);
    }
  };

  const handleGenerateInModal = () => {
    const pwd = generateStrongPassword();
    setCredNew(pwd);
    setCredConfirm(pwd);
    clearFieldError('newPassword');
    clearFieldError('confirmPassword');
    toast.info('Strong password generated');
  };

  const handleViewDetails = (device: DeviceResponse) => {
    if (isAlertLikeSecurity(device?.security_status)) {
      onViewDetail(String(device?.id ?? ''), device);
      return;
    }
    openDetails(device);
  };

  const detailFirmware = tableFirmwareDisplay(detailsDevice?.firmware_version);
  const detailMac = displayMac(detailsDevice?.mac_address);
  const detailUsername = detailsDevice?.device_username?.trim() || FALLBACK;

  const canSubmitHealthy =
    !!detailsDevice &&
    !pwdBusy &&
    credCurrent.trim().length > 0 &&
    modalValidation.ok &&
    ((usernameChanging && !wantsPassword) ||
      (wantsPassword && allChecklistMetHealthy && credNew === credConfirm));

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
              Back to Dashboard
            </Button>
          </div>
          <ThemeToggle />
        </div>

        <Card className="border-0 shadow-lg bg-white dark:bg-slate-800 dark:border dark:border-slate-700">
          <CardHeader>
            <CardTitle className="text-2xl text-slate-800 dark:text-white">
              All Connected Devices ({loading ? '…' : devices.length})
            </CardTitle>
          </CardHeader>
          <CardContent>
            <div className="rounded-xl border border-slate-200 dark:border-slate-700 overflow-hidden">
              <Table>
                <TableHeader>
                  <TableRow className="bg-slate-50 dark:bg-slate-900 hover:bg-slate-50 dark:hover:bg-slate-900">
                    <TableHead className="text-slate-700 dark:text-slate-300 uppercase text-xs tracking-wider">
                      Device
                    </TableHead>
                    <TableHead className="text-slate-700 dark:text-slate-300 uppercase text-xs tracking-wider">
                      Status
                    </TableHead>
                    <TableHead className="text-slate-700 dark:text-slate-300 uppercase text-xs tracking-wider">
                      Firmware Version
                    </TableHead>
                    <TableHead className="text-slate-700 dark:text-slate-300 uppercase text-xs tracking-wider">
                      Options
                    </TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {loading ? (
                    <TableRow>
                      <TableCell colSpan={4} className="text-center text-slate-500 dark:text-slate-400 py-8">
                        Loading devices…
                      </TableCell>
                    </TableRow>
                  ) : devices.length === 0 ? (
                    <TableRow>
                      <TableCell colSpan={4} className="text-center text-slate-500 dark:text-slate-400 py-8">
                        No devices found.
                      </TableCell>
                    </TableRow>
                  ) : (
                    devices.map((device, index) => {
                      const fw = tableFirmwareDisplay(device?.firmware_version);
                      const credCritical = isAlertLikeSecurity(device?.security_status);
                      const isolated = device?.is_network_isolated === true;
                      return (
                        <TableRow
                          key={device?.id ?? `row-${index}`}
                          className="hover:bg-blue-50/50 dark:hover:bg-slate-700/50 transition-colors"
                        >
                          <TableCell className="text-slate-800 dark:text-slate-200">
                            <span className="font-medium">{deviceDisplayName(device?.name, FALLBACK)}</span>
                            {device?.name ? (
                              <span className="block text-xs text-slate-500 dark:text-slate-400 font-mono mt-0.5">
                                {device.name}
                              </span>
                            ) : null}
                          </TableCell>
                          <TableCell>{getDeviceTableStatusBadge(device)}</TableCell>
                          <TableCell>
                            <span
                              className={
                                credCritical
                                  ? 'text-red-600 dark:text-red-400'
                                  : isolated
                                    ? 'text-red-600 dark:text-red-400'
                                    : 'text-slate-600 dark:text-slate-400'
                              }
                            >
                              {fw}
                              {credCritical ? ' (credential risk)' : null}
                              {isolated && !credCritical ? ' (network contained)' : null}
                              {isolated && credCritical ? ' · contained' : null}
                            </span>
                          </TableCell>
                          <TableCell>
                            {credCritical ? (
                              <Button
                                variant="link"
                                onClick={() => handleViewDetails(device)}
                                className="text-red-600 dark:text-red-400 hover:text-red-700 dark:hover:text-red-300 text-xs p-0 h-auto"
                              >
                                Fix Now
                              </Button>
                            ) : isolated ? (
                              <Button
                                variant="link"
                                onClick={() => onViewIncidentHistory()}
                                className="text-red-600 dark:text-red-400 hover:text-red-700 dark:hover:text-red-300 text-xs p-0 h-auto"
                              >
                                Incident response
                              </Button>
                            ) : (
                              <Button
                                variant="link"
                                onClick={() => handleViewDetails(device)}
                                className="text-blue-600 dark:text-blue-400 hover:text-blue-700 dark:hover:text-blue-300 text-xs p-0 h-auto"
                              >
                                Details
                              </Button>
                            )}
                          </TableCell>
                        </TableRow>
                      );
                    })
                  )}
                </TableBody>
              </Table>
            </div>
          </CardContent>
        </Card>
      </div>

      <Dialog open={detailsOpen} onOpenChange={setDetailsOpenSafe}>
        <DialogContent className="sm:max-w-md bg-white dark:bg-slate-800 border-slate-200 dark:border-slate-700">
          <DialogHeader>
            <DialogTitle className="text-slate-800 dark:text-white">
              {deviceDisplayName(detailsDevice?.name, 'Device')} — Details
            </DialogTitle>
            <DialogDescription className="text-slate-600 dark:text-slate-400">
              Connection and security identifiers for this device.
            </DialogDescription>
          </DialogHeader>
          <div className="grid gap-4 py-2 text-sm">
            <div>
              <p className="text-slate-500 dark:text-slate-400 mb-1">Device ID</p>
              <p className="text-slate-800 dark:text-slate-200 font-mono text-xs">{detailsDevice?.name ?? FALLBACK}</p>
            </div>
            <div>
              <p className="text-slate-500 dark:text-slate-400 mb-1">Device username</p>
              <p className="text-slate-800 dark:text-slate-200 font-mono">{detailUsername}</p>
            </div>
            <div>
              <p className="text-slate-500 dark:text-slate-400 mb-1">MAC address</p>
              <p className="text-slate-800 dark:text-slate-200 font-mono">{detailMac}</p>
            </div>
            <div>
              <p className="text-slate-500 dark:text-slate-400 mb-1">Firmware version</p>
              <p className="text-slate-800 dark:text-slate-200 font-mono">{detailFirmware}</p>
            </div>
          </div>
          <div className="cyber-device-details__actions">
            <button
              type="button"
              className="cyber-btn-password-reset"
              disabled={!detailsDevice}
              onClick={handleResetPasswordClick}
            >
              <KeyRound aria-hidden />
              Reset password
            </button>
          </div>
        </DialogContent>
      </Dialog>

      {/* Healthy devices: compact modal, same updateDeviceCredentials + checklist */}
      <Dialog
        open={healthyPwdOpen}
        onOpenChange={(open) => {
          setHealthyPwdOpen(open);
          if (!open) resetHealthyForm();
        }}
      >
        <DialogContent className="flex max-h-[90vh] flex-col gap-0 overflow-y-auto sm:max-w-lg border-border bg-card p-0">
          <div className="border-b border-border p-6 pb-4">
            <DialogHeader>
              <DialogTitle className="text-foreground">Update device login</DialogTitle>
              <DialogDescription>
                Change the device login name and/or password for{' '}
                <span className="font-mono text-foreground">{detailsDevice?.name ?? FALLBACK}</span> — status is
                routine (healthy).
              </DialogDescription>
            </DialogHeader>
          </div>
          <form onSubmit={(e) => void handleHealthySubmit(e)} className="flex flex-col gap-4 p-6 pt-4">
            <div className="space-y-2">
              <Label htmlFor="modal-cur-pw">Current password</Label>
              <div className="relative">
                <Input
                  id="modal-cur-pw"
                  type={showCur ? 'text' : 'password'}
                  value={credCurrent}
                  onChange={(e) => {
                    setCredCurrent(e.target.value);
                    clearFieldError('currentPassword');
                  }}
                  disabled={pwdBusy}
                  className="h-11 pr-10"
                  autoComplete="current-password"
                />
                <button
                  type="button"
                  className="absolute right-3 top-1/2 -translate-y-1/2 text-muted-foreground hover:text-foreground"
                  onClick={() => setShowCur(!showCur)}
                >
                  {showCur ? <EyeOff className="size-4" /> : <Eye className="size-4" />}
                </button>
              </div>
              {fieldErrors.currentPassword ? (
                <p className="text-sm text-destructive">{fieldErrors.currentPassword}</p>
              ) : null}
            </div>

            <div className="space-y-2">
              <Label htmlFor="modal-new-user">New login name</Label>
              <Input
                id="modal-new-user"
                type="text"
                value={credNewUsername}
                onChange={(e) => {
                  setCredNewUsername(e.target.value);
                  clearFieldError('newDeviceUsername');
                }}
                disabled={pwdBusy}
                className="h-11 font-mono"
                autoComplete="username"
                spellCheck={false}
              />
              <p className="text-xs text-muted-foreground">
                Local device username (not the system ID). Letters, numbers, <span className="font-mono">.</span>{' '}
                <span className="font-mono">_</span> <span className="font-mono">-</span> only.
              </p>
              {fieldErrors.newDeviceUsername ? (
                <p className="text-sm text-destructive">{fieldErrors.newDeviceUsername}</p>
              ) : null}
            </div>

            <div className="space-y-2">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <Label htmlFor="modal-new-pw">New password</Label>
                <Button type="button" variant="ghost" size="sm" className="h-auto gap-1 px-2 py-1 text-blue-600 dark:text-blue-400" onClick={handleGenerateInModal}>
                  <RefreshCw className="size-3.5" />
                  Generate strong password
                </Button>
              </div>
              <div className="relative">
                <Input
                  id="modal-new-pw"
                  type={showNew ? 'text' : 'password'}
                  value={credNew}
                  onChange={(e) => {
                    setCredNew(e.target.value);
                    clearFieldError('newPassword');
                  }}
                  disabled={pwdBusy}
                  className="h-11 pr-10"
                  autoComplete="new-password"
                />
                <button
                  type="button"
                  className="absolute right-3 top-1/2 -translate-y-1/2 text-muted-foreground hover:text-foreground"
                  onClick={() => setShowNew(!showNew)}
                >
                  {showNew ? <EyeOff className="size-4" /> : <Eye className="size-4" />}
                </button>
              </div>
              {fieldErrors.newPassword ? (
                <p className="text-sm text-destructive">{fieldErrors.newPassword}</p>
              ) : null}
            </div>

            <div className="space-y-2">
              <Label htmlFor="modal-conf-pw">Confirm new password</Label>
              <div className="relative">
                <Input
                  id="modal-conf-pw"
                  type={showConf ? 'text' : 'password'}
                  value={credConfirm}
                  onChange={(e) => {
                    setCredConfirm(e.target.value);
                    clearFieldError('confirmPassword');
                  }}
                  disabled={pwdBusy}
                  className="h-11 pr-10"
                  autoComplete="new-password"
                />
                <button
                  type="button"
                  className="absolute right-3 top-1/2 -translate-y-1/2 text-muted-foreground hover:text-foreground"
                  onClick={() => setShowConf(!showConf)}
                >
                  {showConf ? <EyeOff className="size-4" /> : <Eye className="size-4" />}
                </button>
              </div>
              {fieldErrors.confirmPassword ? (
                <p className="text-sm text-destructive">{fieldErrors.confirmPassword}</p>
              ) : null}
            </div>

            <div className="rounded-lg border border-border bg-muted/40 p-3">
              <div className="mb-2 flex items-center gap-2 text-sm font-medium text-foreground">
                <Shield className="size-4 text-blue-600 dark:text-blue-400" />
                Password requirements
                {usernameChanging && !wantsPassword ? (
                  <span className="font-normal text-muted-foreground">(optional if you only change the login name)</span>
                ) : null}
              </div>
              <ul className="space-y-2">
                {passwordRequirements.map((req, i) => (
                  <li key={i} className="flex items-start gap-2 text-sm transition-colors duration-200">
                    {!wantsPassword ? (
                      <span className="mt-0.5 size-4 shrink-0 text-muted-foreground">—</span>
                    ) : req.met ? (
                      <CheckCircle2
                        className="mt-0.5 size-4 shrink-0 text-green-600 dark:text-green-500"
                        aria-hidden
                      />
                    ) : (
                      <XCircle
                        className="mt-0.5 size-4 shrink-0 text-red-500/85 dark:text-red-400/90"
                        aria-hidden
                      />
                    )}
                    <span
                      className={
                        !wantsPassword
                          ? 'text-muted-foreground'
                          : req.met
                            ? 'font-medium text-green-700 dark:text-green-400'
                            : 'text-muted-foreground'
                      }
                    >
                      {req.text}
                    </span>
                  </li>
                ))}
              </ul>
            </div>

            <Separator />

            <div className="flex flex-wrap justify-end gap-2 pt-1">
              <Button
                type="button"
                variant="outline"
                onClick={() => {
                  setHealthyPwdOpen(false);
                  resetHealthyForm();
                }}
                disabled={pwdBusy}
              >
                Cancel
              </Button>
              <Button type="submit" disabled={!canSubmitHealthy}>
                {pwdBusy ? (
                  <>
                    <RefreshCw className="mr-2 size-4 animate-spin" />
                    Saving…
                  </>
                ) : (
                  <>
                    <Lock className="mr-2 size-4" />
                    Save login
                  </>
                )}
              </Button>
            </div>
          </form>
        </DialogContent>
      </Dialog>

      {/* At-risk devices: warn + navigate to full Change Password page */}
      <AlertDialog
        open={riskPwdOpen}
        onOpenChange={(open) => {
          if (!open) setRiskPwdOpen(false);
        }}
      >
        <AlertDialogContent
          className={cn('gap-0 border border-border bg-card p-0 text-card-foreground shadow-lg sm:max-w-md')}
        >
          <div className="flex min-w-0 flex-col gap-6 p-6 text-left">
            <AlertDialogHeader className="gap-3 text-left sm:text-left">
              <AlertDialogTitle className="text-lg font-semibold tracking-tight text-foreground">
                Security vulnerability detected
              </AlertDialogTitle>
              <AlertDialogDescription asChild>
                <div className="space-y-3 text-sm leading-relaxed text-muted-foreground">
                  <p className="font-medium text-destructive">
                    Security Vulnerability Detected: High-strength password update required.
                  </p>
                  <p>
                    Continue to the full password workflow for{' '}
                    <span className="font-mono text-foreground">{detailsDevice?.name ?? FALLBACK}</span> — you will use
                    the checklist, strength meter, and generator to meet policy.
                  </p>
                </div>
              </AlertDialogDescription>
            </AlertDialogHeader>
            <div className="flex w-full flex-wrap items-center justify-between gap-4 border-t border-border pt-6">
              <button
                type="button"
                className="inline-flex h-10 shrink-0 items-center justify-center rounded-md border border-border bg-secondary px-4 text-sm font-medium text-secondary-foreground shadow-sm transition-colors hover:bg-muted"
                onClick={() => setRiskPwdOpen(false)}
              >
                Cancel
              </button>
              <button
                type="button"
                className="inline-flex h-10 shrink-0 items-center justify-center rounded-md bg-destructive px-4 text-sm font-medium text-destructive-foreground shadow-sm transition-opacity hover:opacity-90"
                onClick={handleRiskContinue}
              >
                Continue to password update
              </button>
            </div>
          </div>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}

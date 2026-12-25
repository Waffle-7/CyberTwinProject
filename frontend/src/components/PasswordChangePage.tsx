import { useEffect, useMemo, useState } from 'react';
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from './ui/card';
import { Button } from './ui/button';
import { Input } from './ui/input';
import { Label } from './ui/label';
import { Alert, AlertDescription } from './ui/alert';
import { Badge } from './ui/badge';
import { Separator } from './ui/separator';
import {
  ArrowLeft,
  Camera,
  Lock,
  Eye,
  EyeOff,
  CheckCircle2,
  XCircle,
  AlertTriangle,
  Shield,
  Key,
  RefreshCw,
} from 'lucide-react';
import { toast } from 'sonner';
import { ThemeToggle } from './ThemeToggle';
import {
  formatDeviceCredentialApiError,
  generateStrongPassword,
  updateDeviceCredentials,
  validateDeviceCredentialForm,
  buildDeviceCredentialPayload,
  type DeviceResponse,
} from '@/services';
import { deviceDisplayName } from '@/lib/deviceRegistry';

interface PasswordChangePageProps {
  /** When set (e.g. from Device Management), form targets this device’s credentials */
  device: DeviceResponse | null;
  /** Back control label, e.g. "Back to Device Management" */
  backLabel: string;
  onBack: () => void;
}

function fwDisplay(v: string | null | undefined): string {
  if (v == null || String(v).trim() === '') return '—';
  const t = String(v).trim();
  return t.startsWith('v') ? t : `v${t}`;
}

export function PasswordChangePage({ device, backLabel, onBack }: PasswordChangePageProps) {
  const [currentPassword, setCurrentPassword] = useState('');
  const [newDeviceUsername, setNewDeviceUsername] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [showCurrentPassword, setShowCurrentPassword] = useState(false);
  const [showNewPassword, setShowNewPassword] = useState(false);
  const [showConfirmPassword, setShowConfirmPassword] = useState(false);
  const [isChanging, setIsChanging] = useState(false);
  const [isSuccess, setIsSuccess] = useState(false);

  useEffect(() => {
    setNewDeviceUsername(device?.device_username?.trim() ? device.device_username : '');
  }, [device?.id, device?.device_username]);

  const displayTitle = device ? deviceDisplayName(device.name, 'Device') : 'Your device';

  /** Same rules as validateDeviceCredentialForm + UX checklist */
  const passwordRequirements = useMemo(
    () => [
      { met: newPassword.length >= 8, text: 'At least 8 characters' },
      {
        met: /[a-z]/.test(newPassword) && /[A-Z]/.test(newPassword),
        text: 'Uppercase and lowercase letters',
      },
      { met: /\d/.test(newPassword), text: 'At least one number' },
      { met: /[^A-Za-z0-9\s]/.test(newPassword), text: 'At least one special character' },
    ],
    [newPassword],
  );

  const allChecklistMet = useMemo(
    () => passwordRequirements.every((r) => r.met),
    [passwordRequirements],
  );

  const usernameChanging =
    device != null &&
    newDeviceUsername.trim() !== (device.device_username ?? '').trim();
  const wantsPassword = newPassword.length > 0 || confirmPassword.length > 0;

  const validation = useMemo(
    () =>
      validateDeviceCredentialForm(
        {
          currentPassword,
          newDeviceUsername,
          newPassword,
          confirmPassword,
        },
        { previousDeviceUsername: device?.device_username ?? '' },
      ),
    [currentPassword, newDeviceUsername, newPassword, confirmPassword, device?.device_username],
  );

  const canSubmit =
    device != null &&
    !isChanging &&
    !isSuccess &&
    currentPassword.trim().length > 0 &&
    validation.ok &&
    ((usernameChanging && !wantsPassword) ||
      (wantsPassword && allChecklistMet && newPassword === confirmPassword && newPassword.length > 0));

  const showFactoryAlert =
    device != null &&
    (device.device_password === 'admin' ||
      device.device_password === device.device_username ||
      device.device_username === 'admin');

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!device) {
      toast.error('No device selected', { description: 'Open Change Password from Device Management.' });
      return;
    }
    if (wantsPassword && !allChecklistMet) {
      toast.error('Complete every checklist item before continuing.');
      return;
    }
    if (!validation.ok) {
      toast.error('Please fix the highlighted fields.');
      return;
    }

    setIsChanging(true);
    try {
      await updateDeviceCredentials(
        device.id,
        buildDeviceCredentialPayload(
          {
            currentPassword,
            newDeviceUsername,
            newPassword,
            confirmPassword,
          },
          device.device_username ?? '',
        ),
      );
      setIsSuccess(true);
      toast.success('Device login updated', {
        description: `${displayTitle} credentials saved to the server.`,
      });
    } catch (err) {
      toast.error('Could not update login', {
        description: formatDeviceCredentialApiError(err),
      });
    } finally {
      setIsChanging(false);
    }
  };

  const handleGeneratePassword = () => {
    const pwd = generateStrongPassword();
    setNewPassword(pwd);
    setConfirmPassword(pwd);
    toast.info('Strong password generated');
  };

  if (isSuccess) {
    return (
      <div className="min-h-screen bg-gradient-to-br from-slate-50 via-blue-50 to-indigo-50 dark:from-slate-900 dark:via-slate-800 dark:to-slate-900 transition-colors duration-300 p-6">
        <div className="max-w-4xl mx-auto">
          <div className="flex items-center justify-between mb-6">
            <Button
              variant="ghost"
              onClick={onBack}
              className="text-blue-600 dark:text-blue-400 hover:text-blue-700 dark:hover:text-blue-300 hover:bg-blue-50 dark:hover:bg-slate-700"
            >
              <ArrowLeft className="w-4 h-4 mr-2" />
              {backLabel}
            </Button>
            <ThemeToggle />
          </div>

          <Card className="border-0 shadow-lg bg-white dark:bg-slate-800 dark:border dark:border-slate-700">
            <CardContent className="pt-12 pb-12 text-center">
              <div className="mx-auto w-20 h-20 bg-gradient-to-br from-green-100 to-emerald-100 dark:from-green-900 dark:to-emerald-900 rounded-full flex items-center justify-center mb-6">
                <CheckCircle2 className="w-10 h-10 text-green-600 dark:text-green-400" />
              </div>
              <h2 className="text-3xl text-slate-800 dark:text-white mb-3">Login updated successfully</h2>
              <p className="text-slate-600 dark:text-slate-400 mb-8 max-w-md mx-auto">
                {displayTitle} login name and/or password are now saved on the server.
              </p>

              <Button
                onClick={onBack}
                className="bg-gradient-to-r from-blue-500 to-indigo-600 hover:from-blue-600 hover:to-indigo-700"
              >
                {backLabel}
              </Button>
            </CardContent>
          </Card>
        </div>
      </div>
    );
  }

  return (
    <div className="min-h-screen bg-gradient-to-br from-slate-50 via-blue-50 to-indigo-50 dark:from-slate-900 dark:via-slate-800 dark:to-slate-900 transition-colors duration-300 p-6">
      <div className="max-w-4xl mx-auto">
        <div className="flex items-center justify-between mb-6">
          <Button
            variant="ghost"
            onClick={onBack}
            className="text-blue-600 dark:text-blue-400 hover:text-blue-700 dark:hover:text-blue-300 hover:bg-blue-50 dark:hover:bg-slate-700"
          >
            <ArrowLeft className="w-4 h-4 mr-2" />
            {backLabel}
          </Button>
          <ThemeToggle />
        </div>

        <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
          <div className="lg:col-span-2">
            <Card className="border-0 shadow-lg bg-white dark:bg-slate-800 dark:border dark:border-slate-700">
              <CardHeader>
                <div className="flex items-center gap-4 mb-2">
                  <div className="w-14 h-14 bg-gradient-to-br from-blue-100 to-indigo-100 dark:from-blue-900 dark:to-indigo-900 rounded-xl flex items-center justify-center">
                    <Camera className="w-7 h-7 text-blue-600 dark:text-blue-400" />
                  </div>
                  <div>
                    <CardTitle className="text-2xl text-slate-800 dark:text-white">Change device login</CardTitle>
                    <CardDescription className="mt-1 dark:text-slate-400">{displayTitle}</CardDescription>
                  </div>
                </div>
              </CardHeader>
              <CardContent>
                {showFactoryAlert ? (
                  <Alert className="mb-6 border-0 shadow-md bg-gradient-to-r from-amber-50 to-orange-50 dark:from-amber-950/30 dark:to-orange-950/30">
                    <AlertTriangle className="h-5 w-5 text-amber-600 dark:text-amber-400" />
                    <AlertDescription className="text-amber-800 dark:text-amber-200">
                      <strong>Security alert:</strong> This device may still be using default login credentials. Update
                      the login name and/or password.
                    </AlertDescription>
                  </Alert>
                ) : null}

                <form onSubmit={(e) => void handleSubmit(e)} className="space-y-6">
                  <div className="space-y-2">
                    <Label htmlFor="current-password" className="text-slate-700 dark:text-slate-300">
                      Current password
                    </Label>
                    <div className="relative">
                      <Input
                        id="current-password"
                        type={showCurrentPassword ? 'text' : 'password'}
                        value={currentPassword}
                        onChange={(e) => setCurrentPassword(e.target.value)}
                        placeholder={
                          device?.device_username ? `Enter current password (${device.device_username})` : 'Enter current password'
                        }
                        className="h-12 pr-10 bg-slate-50 dark:bg-slate-900 border-slate-200 dark:border-slate-600"
                        disabled={isChanging || !device}
                        autoComplete="current-password"
                      />
                      <button
                        type="button"
                        onClick={() => setShowCurrentPassword(!showCurrentPassword)}
                        className="absolute right-3 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-600 dark:hover:text-slate-300"
                      >
                        {showCurrentPassword ? <EyeOff className="w-5 h-5" /> : <Eye className="w-5 h-5" />}
                      </button>
                    </div>
                    {device ? (
                      <p className="text-xs text-slate-500 dark:text-slate-400">
                        Default password is often <span className="font-mono">admin</span> unless it was changed.
                      </p>
                    ) : (
                      <p className="text-xs text-amber-700 dark:text-amber-400">
                        Select this flow from Device Management to update a specific device.
                      </p>
                    )}
                  </div>

                  <div className="space-y-2">
                    <Label htmlFor="new-login-name" className="text-slate-700 dark:text-slate-300">
                      New login name
                    </Label>
                    <Input
                      id="new-login-name"
                      type="text"
                      value={newDeviceUsername}
                      onChange={(e) => setNewDeviceUsername(e.target.value)}
                      className="h-12 bg-slate-50 dark:bg-slate-900 border-slate-200 dark:border-slate-600 font-mono"
                      disabled={isChanging || !device}
                      autoComplete="username"
                      spellCheck={false}
                    />
                    <p className="text-xs text-slate-500 dark:text-slate-400">
                      Device account username (not the system ID). Letters, numbers,{' '}
                      <span className="font-mono">.</span> <span className="font-mono">_</span>{' '}
                      <span className="font-mono">-</span> only.
                    </p>
                    {!validation.ok && validation.errors?.newDeviceUsername ? (
                      <p className="text-xs text-red-600 dark:text-red-400">
                        {validation.errors.newDeviceUsername}
                      </p>
                    ) : null}
                  </div>

                  <Separator />

                  <div className="space-y-2">
                    <div className="flex items-center justify-between gap-2 flex-wrap">
                      <Label htmlFor="new-password" className="text-slate-700 dark:text-slate-300">
                        New password
                      </Label>
                      <Button
                        type="button"
                        variant="ghost"
                        size="sm"
                        onClick={handleGeneratePassword}
                        className="text-blue-600 dark:text-blue-400 hover:text-blue-700 dark:hover:text-blue-300 h-auto p-1"
                      >
                        <RefreshCw className="w-3 h-3 mr-1" />
                        Generate strong password
                      </Button>
                    </div>
                    <div className="relative">
                      <Input
                        id="new-password"
                        type={showNewPassword ? 'text' : 'password'}
                        value={newPassword}
                        onChange={(e) => setNewPassword(e.target.value)}
                        placeholder="Enter new password"
                        className="h-12 pr-10 bg-slate-50 dark:bg-slate-900 border-slate-200 dark:border-slate-600"
                        disabled={isChanging || !device}
                        autoComplete="new-password"
                      />
                      <button
                        type="button"
                        onClick={() => setShowNewPassword(!showNewPassword)}
                        className="absolute right-3 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-600 dark:hover:text-slate-300"
                      >
                        {showNewPassword ? <EyeOff className="w-5 h-5" /> : <Eye className="w-5 h-5" />}
                      </button>
                    </div>
                  </div>

                  <div className="space-y-2">
                    <Label htmlFor="confirm-password" className="text-slate-700 dark:text-slate-300">
                      Confirm new password
                    </Label>
                    <div className="relative">
                      <Input
                        id="confirm-password"
                        type={showConfirmPassword ? 'text' : 'password'}
                        value={confirmPassword}
                        onChange={(e) => setConfirmPassword(e.target.value)}
                        placeholder="Confirm new password"
                        className="h-12 pr-10 bg-slate-50 dark:bg-slate-900 border-slate-200 dark:border-slate-600"
                        disabled={isChanging || !device}
                        autoComplete="new-password"
                      />
                      <button
                        type="button"
                        onClick={() => setShowConfirmPassword(!showConfirmPassword)}
                        className="absolute right-3 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-600 dark:hover:text-slate-300"
                      >
                        {showConfirmPassword ? <EyeOff className="w-5 h-5" /> : <Eye className="w-5 h-5" />}
                      </button>
                    </div>
                    {confirmPassword && newPassword !== confirmPassword ? (
                      <p className="text-xs text-red-600 dark:text-red-400 flex items-center gap-1">
                        <XCircle className="w-3 h-3" />
                        Passwords do not match
                      </p>
                    ) : null}
                    {confirmPassword && newPassword === confirmPassword && newPassword.length > 0 ? (
                      <p className="text-xs text-green-600 dark:text-green-400 flex items-center gap-1">
                        <CheckCircle2 className="w-3 h-3" />
                        Passwords match
                      </p>
                    ) : null}
                  </div>

                  <Button
                    type="submit"
                    disabled={!canSubmit || !device}
                    className="w-full h-12 bg-gradient-to-r from-blue-500 to-indigo-600 hover:from-blue-600 hover:to-indigo-700 disabled:opacity-50"
                  >
                    {isChanging ? (
                      <>
                        <RefreshCw className="w-4 h-4 mr-2 animate-spin" />
                        Saving…
                      </>
                    ) : (
                      <>
                        <Lock className="w-4 h-4 mr-2" />
                        Save login
                      </>
                    )}
                  </Button>
                </form>
              </CardContent>
            </Card>
          </div>

          <div className="space-y-6">
            <Card className="border-0 shadow-lg bg-white dark:bg-slate-800 dark:border dark:border-slate-700">
              <CardHeader>
                <CardTitle className="text-slate-800 dark:text-white">Device information</CardTitle>
              </CardHeader>
              <CardContent className="space-y-3 text-sm">
                <div className="flex justify-between gap-2">
                  <span className="text-slate-600 dark:text-slate-400">Device name</span>
                  <span className="text-slate-800 dark:text-slate-200 text-right">{displayTitle}</span>
                </div>
                <Separator />
                <div className="flex justify-between gap-2">
                  <span className="text-slate-600 dark:text-slate-400">Model / type</span>
                  <span className="text-slate-800 dark:text-slate-200 text-right">{device?.type ?? '—'}</span>
                </div>
                <Separator />
                <div className="flex justify-between gap-2">
                  <span className="text-slate-600 dark:text-slate-400">Device ID</span>
                  <span className="text-slate-800 dark:text-slate-200 font-mono text-xs text-right break-all">
                    {device?.name ?? '—'}
                  </span>
                </div>
                <Separator />
                <div className="flex justify-between gap-2">
                  <span className="text-slate-600 dark:text-slate-400">Current login name</span>
                  <span className="text-slate-800 dark:text-slate-200 font-mono text-xs text-right break-all">
                    {device?.device_username ?? '—'}
                  </span>
                </div>
                <Separator />
                <div className="flex justify-between gap-2">
                  <span className="text-slate-600 dark:text-slate-400">Firmware</span>
                  <span className="text-slate-800 dark:text-slate-200">{device ? fwDisplay(device.firmware_version) : '—'}</span>
                </div>
                <Separator />
                <div className="flex justify-between gap-2 items-center">
                  <span className="text-slate-600 dark:text-slate-400">Status</span>
                  {device ? (
                    <Badge
                      className={
                        /alert|critical/i.test(device.security_status)
                          ? 'bg-red-500'
                          : /warning/i.test(device.security_status)
                            ? 'bg-amber-500'
                            : 'bg-green-500'
                      }
                    >
                      {device.security_status}
                    </Badge>
                  ) : (
                    <span className="text-slate-500">—</span>
                  )}
                </div>
              </CardContent>
            </Card>

            <Card className="border-0 shadow-lg bg-gradient-to-br from-blue-50 to-indigo-50 dark:from-blue-950/30 dark:to-indigo-950/30 dark:border dark:border-slate-700">
              <CardHeader>
                <CardTitle className="text-slate-800 dark:text-white flex items-center gap-2 flex-wrap">
                  <Shield className="w-5 h-5 text-blue-600 dark:text-blue-400" />
                  Password requirements
                  {usernameChanging && !wantsPassword ? (
                    <span className="text-xs font-normal text-slate-500 dark:text-slate-400">
                      (optional if you only change the login name)
                    </span>
                  ) : null}
                </CardTitle>
              </CardHeader>
              <CardContent className="space-y-3">
                {passwordRequirements.map((req, index) => (
                  <div key={index} className="flex items-start gap-2 text-sm transition-colors duration-200">
                    {!wantsPassword ? (
                      <span className="mt-0.5 size-4 shrink-0 text-slate-400">—</span>
                    ) : req.met ? (
                      <CheckCircle2 className="mt-0.5 size-4 shrink-0 text-green-600 dark:text-green-500" aria-hidden />
                    ) : (
                      <XCircle
                        className="mt-0.5 size-4 shrink-0 text-red-500/85 dark:text-red-400/90"
                        aria-hidden
                      />
                    )}
                    <span
                      className={
                        !wantsPassword
                          ? 'text-slate-500 dark:text-slate-400'
                          : req.met
                            ? 'font-medium text-green-700 dark:text-green-400'
                            : 'text-slate-500 dark:text-slate-400'
                      }
                    >
                      {req.text}
                    </span>
                  </div>
                ))}
              </CardContent>
            </Card>

            <Card className="border-0 shadow-lg bg-white dark:bg-slate-800 dark:border dark:border-slate-700">
              <CardHeader>
                <CardTitle className="text-slate-800 dark:text-white flex items-center gap-2">
                  <Key className="w-5 h-5 text-purple-600 dark:text-purple-400" />
                  Security tips
                </CardTitle>
              </CardHeader>
              <CardContent className="space-y-2 text-xs text-slate-600 dark:text-slate-400">
                <p>• Avoid using personal information in passwords</p>
                <p>• Use a unique password for each device</p>
                <p>• Consider using a password manager</p>
                <p>• Update passwords regularly</p>
                <p>• Never share device passwords</p>
              </CardContent>
            </Card>
          </div>
        </div>
      </div>
    </div>
  );
}

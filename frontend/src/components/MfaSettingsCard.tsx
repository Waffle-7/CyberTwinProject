import { useEffect, useState } from 'react';
import {
  KeyRound,
  ShieldCheck,
  ShieldAlert,
  Loader2,
  Copy,
  CheckCircle2,
} from 'lucide-react';
import { toast } from 'sonner';

import { cn } from './ui/utils';

import { Card, CardContent, CardDescription, CardHeader, CardTitle } from './ui/card';
import { Button } from './ui/button';
import { Input } from './ui/input';
import { Label } from './ui/label';
import { Badge } from './ui/badge';
import { Alert, AlertDescription } from './ui/alert';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from './ui/dialog';

import {
  mfaService,
  type MfaEnrollResponse,
  type MfaStatusResponse,
} from '../services/authService';

type EnrollPhase = 'idle' | 'enrolling' | 'confirming' | 'showing-codes';

export function MfaSettingsCard() {
  const [status, setStatus] = useState<MfaStatusResponse | null>(null);
  const [loading, setLoading] = useState(true);

  const [enrollPhase, setEnrollPhase] = useState<EnrollPhase>('idle');
  const [enrollment, setEnrollment] = useState<MfaEnrollResponse | null>(null);
  const [confirmCode, setConfirmCode] = useState('');
  const [confirmError, setConfirmError] = useState('');
  const [busy, setBusy] = useState(false);
  const [backupCodes, setBackupCodes] = useState<string[]>([]);

  const [disableDialogOpen, setDisableDialogOpen] = useState(false);
  const [disablePassword, setDisablePassword] = useState('');
  const [disableError, setDisableError] = useState('');

  useEffect(() => {
    let cancelled = false;
    mfaService
      .status()
      .then((res) => {
        if (!cancelled) setStatus(res.data);
      })
      .catch(() => {
        if (!cancelled) toast.error('Failed to load MFA status');
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, []);

  async function startEnroll() {
    setBusy(true);
    setEnrollPhase('enrolling');
    try {
      const { data } = await mfaService.enroll();
      setEnrollment(data);
      setEnrollPhase('confirming');
    } catch (err: any) {
      toast.error(err?.response?.data?.detail ?? 'Failed to start enrollment');
      setEnrollPhase('idle');
    } finally {
      setBusy(false);
    }
  }

  async function confirmEnroll() {
    if (!confirmCode.trim()) {
      setConfirmError('Enter the 6-digit code');
      return;
    }
    setBusy(true);
    setConfirmError('');
    try {
      const { data } = await mfaService.confirmEnroll(confirmCode.trim());
      setBackupCodes(data.backup_codes);
      setEnrollPhase('showing-codes');
      setStatus({ mfa_enabled: true, backup_codes_remaining: data.backup_codes.length });
      toast.success('Two-factor authentication enabled');
    } catch (err: any) {
      setConfirmError(err?.response?.data?.detail ?? 'Invalid code');
    } finally {
      setBusy(false);
    }
  }

  function finishEnroll() {
    setEnrollPhase('idle');
    setEnrollment(null);
    setConfirmCode('');
    setBackupCodes([]);
  }

  async function doDisable() {
    if (!disablePassword) {
      setDisableError('Password is required');
      return;
    }
    setBusy(true);
    setDisableError('');
    try {
      await mfaService.disable(disablePassword);
      setStatus({ mfa_enabled: false, backup_codes_remaining: 0 });
      setDisableDialogOpen(false);
      setDisablePassword('');
      toast.success('Two-factor authentication disabled');
    } catch (err: any) {
      setDisableError(err?.response?.data?.detail ?? 'Failed to disable MFA');
    } finally {
      setBusy(false);
    }
  }

  function copyBackupCodes() {
    void navigator.clipboard.writeText(backupCodes.join('\n'));
    toast.success('Backup codes copied');
  }

  const mfaOn = status?.mfa_enabled === true;

  return (
    <Card className="border-0 shadow-lg bg-white dark:bg-slate-800 dark:border dark:border-slate-700">
      <CardHeader className="px-8 pt-6">
        <CardTitle className="flex items-center gap-2 text-slate-800 dark:text-white">
          <KeyRound className="w-6 h-6 text-blue-600 dark:text-blue-400" />
          Two-Factor Authentication
        </CardTitle>
        <CardDescription className="dark:text-slate-400">
          Adds a one-time-code step to every login using an authenticator app (Google
          Authenticator, Authy, 1Password, etc.).
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4 px-8 pb-6">
        {loading ? (
          <div className="flex items-center gap-2 text-muted-foreground">
            <Loader2 className="w-4 h-4 animate-spin" />
            Checking MFA status…
          </div>
        ) : (
          <div className="flex w-full min-w-0 flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
            <div className="flex min-w-0 flex-1 items-center gap-3">
              {mfaOn ? (
                <ShieldCheck className="w-5 h-5 text-green-600" />
              ) : (
                <ShieldAlert className="w-5 h-5 text-amber-600" />
              )}
              <div>
                <p className="font-medium text-slate-800 dark:text-white">
                  {mfaOn ? 'MFA is enabled' : 'MFA is off'}
                </p>
                {mfaOn && (
                  <p className="text-sm text-muted-foreground">
                    {status?.backup_codes_remaining ?? 0} backup codes remaining
                  </p>
                )}
              </div>
            </div>
            <div className="flex shrink-0 justify-end sm:justify-start">
              {mfaOn ? (
                <Button
                  variant="outline"
                  onClick={() => setDisableDialogOpen(true)}
                  className="rounded-lg border-slate-300 font-medium hover:bg-slate-50 dark:border-slate-500 dark:bg-slate-800/40 dark:text-slate-100 dark:hover:border-slate-400 dark:hover:bg-slate-700/60"
                >
                  Disable
                </Button>
              ) : (
                <Button
                  type="button"
                  variant="default"
                  onClick={startEnroll}
                  disabled={busy}
                  className={cn(
                    'h-10 shrink-0 rounded-lg px-4 text-base font-semibold shadow-sm',
                    'transition-opacity hover:opacity-95',
                  )}
                >
                  {busy && (
                    <Loader2
                      className="h-4 w-4 shrink-0 animate-spin text-primary-foreground"
                      aria-hidden
                    />
                  )}
                  Enable MFA
                </Button>
              )}
            </div>
          </div>
        )}
      </CardContent>

      {/* Enroll dialog — QR + confirm code */}
      <Dialog
        open={enrollPhase === 'confirming' || enrollPhase === 'showing-codes'}
        onOpenChange={(open) => {
          if (!open) finishEnroll();
        }}
      >
        <DialogContent className="sm:max-w-md dark:bg-slate-800 dark:border-slate-700">
          {enrollPhase === 'confirming' && enrollment && (
            <>
              <DialogHeader>
                <DialogTitle className="dark:text-white">Set up authenticator</DialogTitle>
                <DialogDescription className="dark:text-slate-400">
                  Scan this QR code with your authenticator app, then enter the 6-digit code
                  it shows.
                </DialogDescription>
              </DialogHeader>
              <div className="space-y-4 py-2">
                <div className="flex justify-center">
                  <img
                    src={`data:image/png;base64,${enrollment.qr_png_base64}`}
                    alt="MFA QR code"
                    className="w-48 h-48 rounded border border-slate-200 dark:border-slate-700"
                  />
                </div>
                <div>
                  <p className="text-xs text-muted-foreground mb-1">
                    Can't scan? Enter this secret manually:
                  </p>
                  <code className="block text-xs bg-slate-100 dark:bg-slate-900 rounded p-2 break-all">
                    {enrollment.secret}
                  </code>
                </div>
                <div className="space-y-2">
                  <Label htmlFor="mfa-confirm" className="dark:text-slate-300">
                    6-digit code
                  </Label>
                  <Input
                    id="mfa-confirm"
                    inputMode="numeric"
                    autoComplete="one-time-code"
                    maxLength={8}
                    value={confirmCode}
                    onChange={(e) => {
                      setConfirmCode(e.target.value);
                      setConfirmError('');
                    }}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter' && !busy) confirmEnroll();
                    }}
                    placeholder="123456"
                    className={confirmError ? 'border-red-500' : ''}
                    autoFocus
                  />
                  {confirmError && (
                    <p className="text-sm text-red-600">{confirmError}</p>
                  )}
                </div>
              </div>
              <DialogFooter>
                <Button variant="outline" onClick={finishEnroll} disabled={busy}>
                  Cancel
                </Button>
                <Button onClick={confirmEnroll} disabled={busy}>
                  {busy && <Loader2 className="w-4 h-4 mr-2 animate-spin" />}
                  Verify &amp; enable
                </Button>
              </DialogFooter>
            </>
          )}
          {enrollPhase === 'showing-codes' && (
            <>
              <DialogHeader>
                <DialogTitle className="dark:text-white">Save your backup codes</DialogTitle>
                <DialogDescription className="dark:text-slate-400">
                  Each code works once and can replace your authenticator if you lose your
                  phone. Store them somewhere safe — they won't be shown again.
                </DialogDescription>
              </DialogHeader>
              <div className="space-y-4 py-2">
                <div className="grid grid-cols-2 gap-2 font-mono text-sm bg-slate-50 dark:bg-slate-900 rounded p-3">
                  {backupCodes.map((c) => (
                    <div key={c}>{c}</div>
                  ))}
                </div>
                <Button variant="outline" onClick={copyBackupCodes} className="w-full">
                  <Copy className="w-4 h-4 mr-2" />
                  Copy all codes
                </Button>
                <Alert className="border-amber-200 dark:border-amber-900 bg-amber-50 dark:bg-amber-950/30">
                  <CheckCircle2 className="h-4 w-4 text-amber-700 dark:text-amber-400" />
                  <AlertDescription className="text-sm text-amber-800 dark:text-amber-200">
                    Keep these in a password manager or print them. Anyone with a code can
                    bypass your authenticator.
                  </AlertDescription>
                </Alert>
              </div>
              <DialogFooter>
                <Button onClick={finishEnroll}>I've saved them</Button>
              </DialogFooter>
            </>
          )}
        </DialogContent>
      </Dialog>

      {/* Disable dialog */}
      <Dialog open={disableDialogOpen} onOpenChange={setDisableDialogOpen}>
        <DialogContent className="sm:max-w-md dark:bg-slate-800 dark:border-slate-700">
          <DialogHeader>
            <DialogTitle className="dark:text-white">Disable MFA</DialogTitle>
            <DialogDescription className="dark:text-slate-400">
              Confirm your password to turn off two-factor authentication. Your existing
              backup codes will be invalidated.
            </DialogDescription>
          </DialogHeader>
          <div className="space-y-2 py-2">
            <Label htmlFor="mfa-disable-pw" className="dark:text-slate-300">
              Password
            </Label>
            <Input
              id="mfa-disable-pw"
              type="password"
              value={disablePassword}
              onChange={(e) => {
                setDisablePassword(e.target.value);
                setDisableError('');
              }}
              onKeyDown={(e) => {
                if (e.key === 'Enter' && !busy) doDisable();
              }}
              className={disableError ? 'border-red-500' : ''}
              autoFocus
            />
            {disableError && <p className="text-sm text-red-600">{disableError}</p>}
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setDisableDialogOpen(false)} disabled={busy}>
              Cancel
            </Button>
            <Button variant="destructive" onClick={doDisable} disabled={busy}>
              {busy && <Loader2 className="w-4 h-4 mr-2 animate-spin" />}
              Disable MFA
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <span hidden>{enrollPhase === 'enrolling' && <Badge>preparing</Badge>}</span>
    </Card>
  );
}

export default MfaSettingsCard;

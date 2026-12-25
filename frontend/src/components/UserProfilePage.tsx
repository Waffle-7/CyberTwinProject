import { useEffect, useState } from 'react';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from './ui/card';
import { Button } from './ui/button';
import { Input } from './ui/input';
import { Label } from './ui/label';
import { Badge } from './ui/badge';
import { Separator } from './ui/separator';
import { Switch } from './ui/switch';
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from './ui/dialog';
import { Avatar, AvatarFallback, AvatarImage } from './ui/avatar';
import { Alert, AlertDescription } from './ui/alert';
import {
  ArrowLeft,
  User,
  Mail,
  Shield,
  Bell,
  Eye,
  Database,
  Share2,
  Lock,
  CheckCircle2,
  AlertTriangle,
} from 'lucide-react';
import { ThemeToggle } from './ThemeToggle';
import { toast } from 'sonner';
import {
  privacyService,
  type ConsentResponse,
  type ConsentTier,
} from '../services';
import { MfaSettingsCard } from './MfaSettingsCard';

interface UserProfilePageProps {
  onBack: () => void;
}

interface ConsentDefinition {
  purpose: string;
  title: string;
  description: string;
  icon: React.ReactNode;
  tier: ConsentTier;
  required?: boolean;
  defaultEnabled: boolean;
}

// Static catalog drawn from docs/privacy/ontology.md. The backend stores actual
// consent state per (user, purpose); the UI only needs the labels + tier hints.
const CONSENT_CATALOG: ConsentDefinition[] = [
  {
    purpose: 'analytics',
    title: 'Data Collection & Analytics',
    description:
      'Allow us to collect device usage data to improve your security experience and provide personalized recommendations.',
    icon: <Database className="w-5 h-5" />,
    tier: 'tier1_functional',
    defaultEnabled: true,
  },
  {
    purpose: 'security_notifications',
    title: 'Security Notifications',
    description:
      'Receive email and push notifications about security alerts, system updates, and important account activities.',
    icon: <Bell className="w-5 h-5" />,
    tier: 'tier1_functional',
    defaultEnabled: true,
  },
  {
    purpose: 'camera_monitoring',
    title: 'Camera Recording & Monitoring',
    description:
      'Enable continuous camera recording and allow AI-powered motion detection analysis for enhanced security.',
    icon: <Eye className="w-5 h-5" />,
    tier: 'tier2_sensitive',
    defaultEnabled: true,
  },
  {
    purpose: 'third_party_sharing',
    title: 'Third-Party Data Sharing',
    description:
      'Share anonymized security data with trusted partners to improve smart home security standards industry-wide.',
    icon: <Share2 className="w-5 h-5" />,
    tier: 'tier3_sharing',
    defaultEnabled: false,
  },
  {
    purpose: 'essential_services',
    title: 'Essential Services',
    description:
      'Required for core security features including authentication, device control, and emergency response systems.',
    icon: <Shield className="w-5 h-5" />,
    tier: 'tier0_essential',
    required: true,
    defaultEnabled: true,
  },
];

interface ConsentRow {
  definition: ConsentDefinition;
  enabled: boolean;
  recordId: number | null;
}

function initialsFromDisplayName(name: string, email: string): string {
  const n = name.trim();
  if (n.length > 0) {
    const parts = n.split(/\s+/).filter(Boolean);
    if (parts.length >= 2) {
      const first = parts[0]![0] ?? '';
      const last = parts[parts.length - 1]![0] ?? '';
      return `${first}${last}`.toUpperCase();
    }
    return n.slice(0, 2).toUpperCase();
  }
  const local = email.split('@')[0] ?? '';
  const fromEmail = local.replace(/[^a-zA-Z0-9]/g, '').slice(0, 2);
  return (fromEmail || '?').toUpperCase();
}

export function UserProfilePage({ onBack }: UserProfilePageProps) {
  const [userData] = useState({
    name: 'Shorouq Alansari',
    email: 'Shorouq.Alansari@example.com',
    avatar: '',
    joinDate: 'January 2024',
  });

  const [rows, setRows] = useState<ConsentRow[]>(
    CONSENT_CATALOG.map((d) => ({
      definition: d,
      enabled: d.defaultEnabled,
      recordId: null,
    }))
  );
  const [loading, setLoading] = useState(true);

  const [showPasswordDialog, setShowPasswordDialog] = useState(false);
  const [pendingPurpose, setPendingPurpose] = useState<string | null>(null);
  const [password, setPassword] = useState('');
  const [passwordError, setPasswordError] = useState('');
  const [isVerifying, setIsVerifying] = useState(false);

  useEffect(() => {
    let cancelled = false;
    (async () => {
      try {
        const { data } = await privacyService.listConsents();
        if (cancelled) return;
        const byPurpose = new Map<string, ConsentResponse>();
        for (const c of data) byPurpose.set(c.purpose, c);
        setRows((current) =>
          current.map((row) => {
            const found = byPurpose.get(row.definition.purpose);
            if (found) {
              return { ...row, enabled: found.granted, recordId: found.id };
            }
            return row;
          })
        );
      } catch (err) {
        toast.error('Could not load consent state — showing defaults', {
          description: 'Check that the API is reachable on the configured base URL.',
        });
      } finally {
        if (!cancelled) setLoading(false);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, []);

  const handleConsentToggle = (purpose: string) => {
    const row = rows.find((r) => r.definition.purpose === purpose);
    if (row?.definition.required) {
      toast.error('This consent is required and cannot be disabled');
      return;
    }
    setPendingPurpose(purpose);
    setShowPasswordDialog(true);
    setPassword('');
    setPasswordError('');
  };

  const handlePasswordConfirm = async () => {
    if (!password) {
      setPasswordError('Password is required');
      return;
    }
    if (!pendingPurpose) return;

    const row = rows.find((r) => r.definition.purpose === pendingPurpose);
    if (!row) return;

    setIsVerifying(true);
    try {
      const nextEnabled = !row.enabled;
      let updated: ConsentResponse;
      if (nextEnabled) {
        const { data } = await privacyService.grantConsent(
          {
            purpose: row.definition.purpose,
            tier: row.definition.tier,
            legal_basis: 'consent',
          },
          password
        );
        updated = data;
      } else if (row.recordId !== null) {
        const { data } = await privacyService.revokeConsent(row.recordId, password);
        updated = data;
      } else {
        // Defaulted-on consent that was never persisted; create it as revoked.
        const { data } = await privacyService.grantConsent(
          {
            purpose: row.definition.purpose,
            tier: row.definition.tier,
            legal_basis: 'consent',
          },
          password
        );
        const { data: revoked } = await privacyService.revokeConsent(data.id, password);
        updated = revoked;
      }

      setRows((current) =>
        current.map((r) =>
          r.definition.purpose === pendingPurpose
            ? { ...r, enabled: updated.granted, recordId: updated.id }
            : r
        )
      );
      toast.success(
        updated.granted
          ? `${row.definition.title} has been enabled`
          : `${row.definition.title} has been disabled`,
        { description: 'Your consent preferences have been updated successfully.' }
      );
      setShowPasswordDialog(false);
      setPendingPurpose(null);
      setPassword('');
    } catch (err: unknown) {
      const message =
        (err as { response?: { data?: { detail?: string } } })?.response?.data?.detail ??
        'Verification failed. Please try again.';
      setPasswordError(message);
    } finally {
      setIsVerifying(false);
    }
  };

  const handleCancelPasswordDialog = () => {
    setShowPasswordDialog(false);
    setPendingPurpose(null);
    setPassword('');
    setPasswordError('');
  };

  const pendingRow = rows.find((r) => r.definition.purpose === pendingPurpose);

  return (
    <div className="min-h-screen bg-gradient-to-br from-slate-50 via-blue-50 to-indigo-50 dark:from-slate-900 dark:via-slate-800 dark:to-slate-900 transition-colors duration-300">
      {/* Header */}
      <header className="bg-white/80 dark:bg-slate-800/80 backdrop-blur-sm border-b border-slate-200 dark:border-slate-700 sticky top-0 z-10 shadow-sm">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-4">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-4">
              <Button
                variant="ghost"
                size="icon"
                onClick={onBack}
                className="hover:bg-slate-100 dark:hover:bg-slate-700"
              >
                <ArrowLeft className="w-5 h-5" />
              </Button>
              <div>
                <h1 className="text-xl text-slate-800 dark:text-white">User Profile & Consent</h1>
                <p className="text-sm text-slate-500 dark:text-slate-400">Manage your account and privacy settings</p>
              </div>
            </div>
            <ThemeToggle />
          </div>
        </div>
      </header>

      <div className="max-w-6xl mx-auto px-4 sm:px-6 lg:px-8 py-8">
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
          {/* Left Column - User Info */}
          <div className="lg:col-span-1">
            <Card className="border-0 shadow-lg bg-white dark:bg-slate-800 dark:border dark:border-slate-700">
              <CardHeader className="text-center pb-4">
                <div className="flex justify-center mb-4">
                  <Avatar className="w-24 h-24 border-4 border-blue-100 dark:border-blue-900">
                    <AvatarImage src={userData.avatar} alt={userData.name} />
                    <AvatarFallback className="text-2xl bg-gradient-to-br from-blue-500 to-indigo-600 text-white">
                      {initialsFromDisplayName(userData.name, userData.email)}
                    </AvatarFallback>
                  </Avatar>
                </div>
                <CardTitle className="text-slate-800 dark:text-white">{userData.name}</CardTitle>
                <CardDescription className="dark:text-slate-400">{userData.email}</CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <Separator />
                <div className="space-y-3">
                  <div className="flex items-center gap-3 text-sm">
                    <User className="w-4 h-4 text-slate-500 dark:text-slate-400" />
                    <span className="text-slate-600 dark:text-slate-300">{userData.name}</span>
                  </div>
                  <div className="flex items-center gap-3 text-sm">
                    <Mail className="w-4 h-4 text-slate-500 dark:text-slate-400" />
                    <span className="text-slate-600 dark:text-slate-300">{userData.email}</span>
                  </div>
                  <div className="flex items-center gap-3 text-sm">
                    <Shield className="w-4 h-4 text-slate-500 dark:text-slate-400" />
                    <span className="text-slate-600 dark:text-slate-300">Member since {userData.joinDate}</span>
                  </div>
                </div>
                <Separator />
                <div className="pt-2">
                  <Alert className="border-blue-200 dark:border-blue-900 bg-blue-50 dark:bg-blue-950/30">
                    <CheckCircle2 className="h-4 w-4 text-blue-600 dark:text-blue-400" />
                    <AlertDescription className="text-sm text-blue-800 dark:text-blue-200">
                      Your account is verified and secure
                    </AlertDescription>
                  </Alert>
                </div>
              </CardContent>
            </Card>
          </div>

          {/* Right Column - MFA + Consent Management */}
          <div className="lg:col-span-2 space-y-6">
            <MfaSettingsCard />
            <Card className="border-0 shadow-lg bg-white dark:bg-slate-800 dark:border dark:border-slate-700">
              <CardHeader>
                <CardTitle className="flex items-center gap-2 text-slate-800 dark:text-white">
                  <Shield className="w-6 h-6 text-blue-600 dark:text-blue-400" />
                  Privacy & Consent Management
                </CardTitle>
                <CardDescription className="dark:text-slate-400">
                  Control how your data is used and what services you authorize. Password confirmation required for changes.
                </CardDescription>
              </CardHeader>
              <CardContent className="space-y-6">
                {/* Info Alert */}
                <Alert className="border-amber-200 dark:border-amber-900 bg-amber-50 dark:bg-amber-950/30">
                  <AlertTriangle className="h-4 w-4 text-amber-600 dark:text-amber-400" />
                  <AlertDescription className="text-sm text-amber-800 dark:text-amber-200">
                    <strong>Important:</strong> Changing consent settings requires password confirmation for security purposes.
                  </AlertDescription>
                </Alert>

                {/* Consent Items */}
                <div className="space-y-4">
                  {rows.map((row, index) => (
                    <div key={row.definition.purpose}>
                      {index > 0 && <Separator className="my-4" />}
                      <div className="flex items-start justify-between gap-4">
                        <div className="flex-1 space-y-1">
                          <div className="flex items-center gap-3">
                            <div className={`p-2 rounded-lg ${
                              row.enabled
                                ? 'bg-green-100 dark:bg-green-950 text-green-600 dark:text-green-400'
                                : 'bg-slate-100 dark:bg-slate-700 text-slate-500 dark:text-slate-400'
                            }`}>
                              {row.definition.icon}
                            </div>
                            <div className="flex items-center gap-2">
                              <h4 className="font-medium text-slate-800 dark:text-white">{row.definition.title}</h4>
                              {row.definition.required && (
                                <Badge variant="outline" className="text-xs border-red-300 dark:border-red-800 text-red-600 dark:text-red-400">
                                  Required
                                </Badge>
                              )}
                              <Badge variant="outline" className="text-xs">
                                {row.definition.tier.replace('_', ' ')}
                              </Badge>
                            </div>
                          </div>
                          <p className="text-sm text-slate-600 dark:text-slate-400 pl-11">{row.definition.description}</p>
                        </div>
                        <div className="flex items-center gap-2">
                          <Switch
                            checked={row.enabled}
                            onCheckedChange={() => handleConsentToggle(row.definition.purpose)}
                            disabled={row.definition.required || loading}
                            className="data-[state=checked]:bg-green-600"
                          />
                        </div>
                      </div>
                    </div>
                  ))}
                </div>

                {/* Summary */}
                <Separator className="my-6" />
                <div className="bg-slate-50 dark:bg-slate-900/50 rounded-lg p-4 space-y-2">
                  <h4 className="font-medium text-slate-800 dark:text-white">Consent Summary</h4>
                  <div className="text-sm">
                    <span className="text-slate-600 dark:text-slate-400">Active Consents:</span>
                    <span className="ml-2 font-medium text-green-600 dark:text-green-400">
                      {rows.filter((r) => r.enabled).length} / {rows.length}
                    </span>
                  </div>
                </div>
              </CardContent>
            </Card>
          </div>
        </div>
      </div>

      {/* Password Confirmation Dialog */}
      <Dialog open={showPasswordDialog} onOpenChange={setShowPasswordDialog}>
        <DialogContent className="sm:max-w-md dark:bg-slate-800 dark:border-slate-700">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2 dark:text-white">
              <Lock className="w-5 h-5 text-blue-600 dark:text-blue-400" />
              Confirm Password
            </DialogTitle>
            <DialogDescription className="dark:text-slate-400">
              Please enter your password to {pendingRow?.enabled ? 'disable' : 'enable'} <strong>{pendingRow?.definition.title}</strong>
            </DialogDescription>
          </DialogHeader>
          <div className="space-y-4 py-4">
            <div className="space-y-2">
              <Label htmlFor="password" className="dark:text-slate-300">Password</Label>
              <Input
                id="password"
                type="password"
                placeholder="Enter your password"
                value={password}
                onChange={(e) => {
                  setPassword(e.target.value);
                  setPasswordError('');
                }}
                onKeyDown={(e) => {
                  if (e.key === 'Enter' && !isVerifying) {
                    handlePasswordConfirm();
                  }
                }}
                className={`h-11 dark:bg-slate-900 dark:border-slate-600 ${
                  passwordError ? 'border-red-500 dark:border-red-500' : ''
                }`}
                autoFocus
              />
              {passwordError && (
                <p className="text-sm text-red-600 dark:text-red-400 flex items-center gap-1">
                  <AlertTriangle className="w-3 h-3" />
                  {passwordError}
                </p>
              )}
            </div>
            <Alert className="border-blue-200 dark:border-blue-900 bg-blue-50 dark:bg-blue-950/30">
              <Shield className="h-4 w-4 text-blue-600 dark:text-blue-400" />
              <AlertDescription className="text-xs text-blue-800 dark:text-blue-200">
                We need to verify your identity before changing consent settings to protect your privacy.
              </AlertDescription>
            </Alert>
          </div>
          <DialogFooter className="gap-2 sm:gap-0">
            <Button
              variant="outline"
              onClick={handleCancelPasswordDialog}
              disabled={isVerifying}
              className="dark:border-slate-600 dark:hover:bg-slate-700"
            >
              Cancel
            </Button>
            <Button
              onClick={handlePasswordConfirm}
              disabled={isVerifying}
              className="bg-gradient-to-r from-blue-500 to-indigo-600 hover:from-blue-600 hover:to-indigo-700"
            >
              {isVerifying ? (
                <>
                  <div className="w-4 h-4 border-2 border-white/30 border-t-white rounded-full animate-spin mr-2" />
                  Verifying...
                </>
              ) : (
                <>
                  <CheckCircle2 className="w-4 h-4 mr-2" />
                  Confirm Change
                </>
              )}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}

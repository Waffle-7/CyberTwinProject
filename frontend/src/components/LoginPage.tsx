import { useState } from 'react';
import axios from 'axios';
import { Button } from './ui/button';
import { Input } from './ui/input';
import { Label } from './ui/label';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from './ui/card';
import { Lock, KeyRound } from 'lucide-react';
import { toast } from 'sonner';
import { ThemeToggle } from './ThemeToggle';
import { authService, mfaService } from '../services/authService';
import { apiReachabilityHint } from '../services/apiBase';

interface LoginPageProps {
  onLogin: () => void;
}

type Step = 'credentials' | 'mfa';

function describeAxiosError(err: unknown, fallback: string): string {
  if (axios.isAxiosError(err)) {
    if (err.code === 'ERR_NETWORK' || err.message === 'Network Error' || !err.response) {
      return `Cannot reach API (${apiReachabilityHint()}). Run the backend on port 8000 and the Vite app on port 3000 (dev proxy forwards /api).`;
    }
    const detail = err.response?.data?.detail;
    if (typeof detail === 'string') return detail;
    if (Array.isArray(detail)) {
      const joined = detail.map((d: { msg?: string }) => d.msg).filter(Boolean).join(' ');
      if (joined) return joined;
    }
  }
  return fallback;
}

export function LoginPage({ onLogin }: LoginPageProps) {
  const [step, setStep] = useState<Step>('credentials');

  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [isSubmitting, setIsSubmitting] = useState(false);

  const [mfaChallenge, setMfaChallenge] = useState<string | null>(null);
  const [mfaCode, setMfaCode] = useState('');

  function persistTokenAndContinue(token: string) {
    localStorage.setItem('access_token', token);
    toast.success('Authentication successful. Redirecting to dashboard...');
    onLogin();
  }

  const handleCredentialsSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setIsSubmitting(true);
    try {
      const { data } = await authService.login({ email, password });
      if (data.mfa_required && data.mfa_challenge) {
        setMfaChallenge(data.mfa_challenge);
        setStep('mfa');
      } else if (data.access_token) {
        persistTokenAndContinue(data.access_token);
      } else {
        toast.error('Unexpected login response from API');
      }
    } catch (err) {
      toast.error(describeAxiosError(err, 'Unable to sign in. Check your email and password.'));
    } finally {
      setIsSubmitting(false);
    }
  };

  const handleMfaSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!mfaChallenge) return;
    setIsSubmitting(true);
    try {
      const { data } = await mfaService.verifyChallenge(mfaChallenge, mfaCode.trim());
      persistTokenAndContinue(data.access_token);
    } catch (err) {
      toast.error(describeAxiosError(err, 'Invalid code. Try again or use a backup code.'));
    } finally {
      setIsSubmitting(false);
    }
  };

  function resetToCredentials() {
    setStep('credentials');
    setMfaChallenge(null);
    setMfaCode('');
  }

  return (
    <div className="min-h-screen flex items-center justify-center bg-gradient-to-br from-blue-50 via-white to-indigo-50 dark:from-slate-900 dark:via-slate-800 dark:to-slate-900 p-4 transition-colors duration-300">
      <div className="absolute top-6 right-6">
        <ThemeToggle />
      </div>
      <Card className="w-full max-w-md shadow-xl border-0 bg-white dark:bg-slate-800 dark:border dark:border-slate-700">
        <CardHeader className="space-y-4 text-center pb-8">
          <div className="mx-auto flex min-h-[5.5rem] items-center justify-center">
            {step === 'credentials' ? (
              <img
                src="/cybertwin-logo.png"
                alt="CyberTwin"
                className="h-24 w-auto max-w-[min(100%,280px)] object-contain rounded-lg ring-1 ring-slate-200/70 dark:ring-slate-600/50"
              />
            ) : (
              <div className="flex h-20 w-20 items-center justify-center rounded-2xl bg-gradient-to-br from-blue-500 to-indigo-600 shadow-lg">
                <KeyRound className="h-10 w-10 text-white" aria-hidden />
              </div>
            )}
          </div>
          <div>
            <CardTitle
              className={`text-3xl mb-2 dark:text-white ${step === 'credentials' ? 'sr-only' : ''}`}
            >
              {step === 'credentials' ? 'CyberTwin' : 'Two-Factor Authentication'}
            </CardTitle>
            <CardDescription className="text-base dark:text-slate-400">
              {step === 'credentials'
                ? 'Sign in to access your smart home security system'
                : 'Enter the 6-digit code from your authenticator app, or a backup code.'}
            </CardDescription>
          </div>
        </CardHeader>
        <CardContent className="pb-8">
          {step === 'credentials' ? (
            <form onSubmit={handleCredentialsSubmit} className="space-y-5">
              <div className="space-y-2">
                <Label htmlFor="email" className="text-slate-700 dark:text-slate-300">Email</Label>
                <Input
                  id="email"
                  type="email"
                  placeholder="you@example.com"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  className="h-12 bg-slate-50 dark:bg-slate-900 border-slate-200 dark:border-slate-600 dark:text-white dark:placeholder:text-slate-500"
                  required
                />
              </div>
              <div className="space-y-2">
                <Label htmlFor="password" className="text-slate-700 dark:text-slate-300">Password</Label>
                <Input
                  id="password"
                  type="password"
                  placeholder="Enter your password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  className="h-12 bg-slate-50 dark:bg-slate-900 border-slate-200 dark:border-slate-600 dark:text-white dark:placeholder:text-slate-500"
                  required
                />
              </div>
              <Button
                type="submit"
                disabled={isSubmitting}
                className="w-full h-12 bg-gradient-to-r from-blue-500 to-indigo-600 hover:from-blue-600 hover:to-indigo-700"
              >
                <Lock className="w-4 h-4 mr-2" />
                {isSubmitting ? 'Signing in…' : 'Sign In Securely'}
              </Button>
              {import.meta.env.DEV ? (
                <p className="text-center text-xs text-slate-500 dark:text-slate-400">
                  Docker dev default: <span className="font-mono">admin@local.dev</span> /{' '}
                  <span className="font-mono">admin123</span>
                </p>
              ) : null}
            </form>
          ) : (
            <form onSubmit={handleMfaSubmit} className="space-y-5">
              <div className="space-y-2">
                <Label htmlFor="mfa-code" className="text-slate-700 dark:text-slate-300">
                  Authentication code
                </Label>
                <Input
                  id="mfa-code"
                  inputMode="numeric"
                  autoComplete="one-time-code"
                  maxLength={12}
                  placeholder="123456"
                  value={mfaCode}
                  onChange={(e) => setMfaCode(e.target.value)}
                  className="h-12 bg-slate-50 dark:bg-slate-900 border-slate-200 dark:border-slate-600 dark:text-white dark:placeholder:text-slate-500 tracking-widest text-center text-lg"
                  autoFocus
                  required
                />
              </div>
              <Button
                type="submit"
                disabled={isSubmitting}
                className="w-full h-12 bg-gradient-to-r from-blue-500 to-indigo-600 hover:from-blue-600 hover:to-indigo-700"
              >
                <KeyRound className="w-4 h-4 mr-2" />
                {isSubmitting ? 'Verifying…' : 'Verify'}
              </Button>
              <Button
                type="button"
                variant="ghost"
                onClick={resetToCredentials}
                disabled={isSubmitting}
                className="w-full"
              >
                Back to sign in
              </Button>
            </form>
          )}
        </CardContent>
      </Card>
    </div>
  );
}

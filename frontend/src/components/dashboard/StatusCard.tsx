import { Card, CardContent, CardHeader, CardTitle } from '../ui/card';
import { Shield } from 'lucide-react';

export type OverallStatus = 'secure' | 'warning' | 'critical';

export interface StatusCardProps {
  securityScore: number;
  overallStatus: OverallStatus;
  title?: string;
}

const statusCopy: Record<OverallStatus, { label: string; tone: string }> = {
  secure: { label: 'Secure', tone: 'text-green-700 dark:text-green-400' },
  warning: { label: 'Warning', tone: 'text-amber-700 dark:text-amber-400' },
  critical: { label: 'Critical', tone: 'text-red-700 dark:text-red-400' },
};

export function StatusCard({
  securityScore,
  overallStatus,
  title = 'Security posture',
}: StatusCardProps) {
  const { label, tone } = statusCopy[overallStatus];

  return (
    <Card data-testid="status-card">
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-slate-800 dark:text-white">
          <Shield className="h-5 w-5" aria-hidden />
          {title}
        </CardTitle>
      </CardHeader>
      <CardContent className="space-y-2">
        <p className="text-3xl font-bold tabular-nums text-slate-900 dark:text-white" aria-label="Security score">
          {securityScore}
          <span className="text-lg font-semibold text-slate-500">/100</span>
        </p>
        <p className={`text-sm font-semibold uppercase tracking-wide ${tone}`} data-testid="status-label">
          {label}
        </p>
      </CardContent>
    </Card>
  );
}

import { AlertTriangle } from 'lucide-react';

export interface ThreatDetectionProps {
  visible: boolean;
  critical: boolean;
  message: string;
  onViewDetails?: () => void;
}

export function ThreatDetection({ visible, critical, message, onViewDetails }: ThreatDetectionProps) {
  if (!visible) {
    return null;
  }

  return (
    <div
      role="alert"
      data-testid="threat-detection"
      className="flex w-full items-start gap-3 rounded-lg px-4 py-3 text-sm font-bold text-white shadow-lg"
      style={{ backgroundColor: critical ? '#dc2626' : '#d97706' }}
    >
      <AlertTriangle className="mt-0.5 h-5 w-5 shrink-0 !text-white" strokeWidth={2.5} aria-hidden />
      <div className="flex min-w-0 flex-1 flex-wrap items-center justify-between gap-4">
        <span className="text-sm font-bold uppercase tracking-widest !text-white">{message}</span>
        {onViewDetails ? (
          <button
            type="button"
            onClick={onViewDetails}
            className="shrink-0 rounded-md border-2 border-white bg-transparent px-3 py-2 text-sm font-bold !text-white transition-colors hover:bg-white hover:!text-red-600"
          >
            View details
          </button>
        ) : null}
      </div>
    </div>
  );
}

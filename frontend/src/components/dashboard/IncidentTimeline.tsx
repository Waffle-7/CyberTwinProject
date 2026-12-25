import { Activity, AlertTriangle, Clock, Shield } from 'lucide-react';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '../ui/card';

export type TimelineEventType = 'critical' | 'warning' | 'info' | 'success';

export interface TimelineEvent {
  id: string;
  message: string;
  time?: string;
  type: TimelineEventType;
}

export interface IncidentTimelineProps {
  events: TimelineEvent[];
  title?: string;
  description?: string;
}

function EventIcon({ type }: { type: TimelineEventType }) {
  if (type === 'critical') {
    return <AlertTriangle className="h-4 w-4 shrink-0 text-red-600" aria-hidden />;
  }
  if (type === 'warning') {
    return <AlertTriangle className="h-4 w-4 shrink-0 text-amber-600" aria-hidden />;
  }
  if (type === 'info') {
    return <Activity className="h-4 w-4 shrink-0 text-blue-500" aria-hidden />;
  }
  return <Shield className="h-4 w-4 shrink-0 text-green-600" aria-hidden />;
}

export function IncidentTimeline({
  events,
  title = 'Recent Events',
  description = 'Latest activity',
}: IncidentTimelineProps) {
  return (
    <Card data-testid="incident-timeline">
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-slate-800 dark:text-white">
          <Clock className="h-5 w-5 text-blue-600" aria-hidden />
          {title}
        </CardTitle>
        <CardDescription>{description}</CardDescription>
      </CardHeader>
      <CardContent>
        <ol className="space-y-3" aria-label="Incident timeline">
          {events.map((event) => (
            <li
              key={event.id}
              className="flex items-center justify-between rounded-lg bg-slate-50 p-3 dark:bg-slate-900/50"
            >
              <div className="flex min-w-0 items-center gap-3">
                <EventIcon type={event.type} />
                <span className="truncate text-sm text-slate-800 dark:text-white">{event.message}</span>
              </div>
              {event.time ? (
                <time className="ml-2 shrink-0 text-sm text-slate-500 dark:text-slate-400">{event.time}</time>
              ) : null}
            </li>
          ))}
        </ol>
        {events.length === 0 ? (
          <p className="text-sm text-slate-500" data-testid="timeline-empty">
            No incidents to display.
          </p>
        ) : null}
      </CardContent>
    </Card>
  );
}

import { Activity } from 'lucide-react';
import { Badge } from '../ui/badge';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '../ui/card';

export interface SensorRow {
  id: string;
  name: string;
  active: boolean;
  location?: string | null;
  isolated?: boolean;
}

export interface SensorDataProps {
  sensors: SensorRow[];
  title?: string;
}

export function SensorData({ sensors, title = 'Motion Sensors' }: SensorDataProps) {
  const activeCount = sensors.filter((s) => s.active).length;

  return (
    <Card data-testid="sensor-data">
      <CardHeader>
        <div className="flex items-center justify-between">
          <div>
            <CardTitle className="flex items-center gap-2 text-slate-800 dark:text-white">
              <Activity className="h-6 w-6 text-orange-600" aria-hidden />
              {title}
            </CardTitle>
            <CardDescription>Real-time motion detection</CardDescription>
          </div>
          <Badge variant="outline" data-testid="sensor-active-count">
            {activeCount} Active
          </Badge>
        </div>
      </CardHeader>
      <CardContent>
        <ul className="grid grid-cols-1 gap-3" aria-label="Sensor list">
          {sensors.map((sensor) => (
            <li
              key={sensor.id}
              className="flex items-center justify-between rounded-xl border border-slate-100 bg-white p-4 dark:border-slate-700 dark:bg-slate-800"
            >
              <div>
                <span className="text-sm text-slate-800 dark:text-white">{sensor.name}</span>
                {sensor.location ? (
                  <p className="text-xs text-slate-500 dark:text-slate-400">{sensor.location}</p>
                ) : null}
                {sensor.isolated ? (
                  <Badge variant="outline" className="mt-1 text-[10px] uppercase">
                    Isolated
                  </Badge>
                ) : null}
              </div>
              <Badge variant={sensor.active ? 'default' : 'secondary'}>
                {sensor.active ? 'Motion' : 'Idle'}
              </Badge>
            </li>
          ))}
        </ul>
        {sensors.length === 0 ? (
          <p className="text-sm text-slate-500" data-testid="sensor-empty">
            No sensors configured.
          </p>
        ) : null}
      </CardContent>
    </Card>
  );
}

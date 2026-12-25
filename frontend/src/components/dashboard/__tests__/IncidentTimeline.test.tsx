import { render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { IncidentTimeline } from '../IncidentTimeline';

describe('IncidentTimeline', () => {
  const events = [
    {
      id: 'e1',
      message: 'Brute force attempt on lock.main',
      time: '2m ago',
      type: 'critical' as const,
    },
    {
      id: 'e2',
      message: 'Device data synced successfully.',
      time: 'Live',
      type: 'success' as const,
    },
  ];

  it('renders timeline events with timestamps', () => {
    render(<IncidentTimeline events={events} description="2 alerts, newest first." />);

    expect(screen.getByTestId('incident-timeline')).toBeInTheDocument();
    expect(screen.getByText('Brute force attempt on lock.main')).toBeInTheDocument();
    expect(screen.getByText('Device data synced successfully.')).toBeInTheDocument();
    expect(screen.getByText('2m ago')).toBeInTheDocument();
    expect(screen.getByText('Live')).toBeInTheDocument();
    expect(screen.getByLabelText('Incident timeline')).toBeInTheDocument();
  });

  it('renders warning and info event icons', () => {
    render(
      <IncidentTimeline
        events={[
          { id: 'w1', message: 'Firmware update recommended', type: 'warning' },
          { id: 'i1', message: 'Telemetry sync completed', type: 'info' },
        ]}
      />,
    );

    expect(screen.getByText('Firmware update recommended')).toBeInTheDocument();
    expect(screen.getByText('Telemetry sync completed')).toBeInTheDocument();
  });

  it('shows empty state when there are no events', () => {
    render(<IncidentTimeline events={[]} />);

    expect(screen.getByTestId('timeline-empty')).toHaveTextContent('No incidents to display.');
  });
});

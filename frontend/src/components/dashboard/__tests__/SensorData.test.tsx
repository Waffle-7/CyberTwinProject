import { render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { SensorData } from '../SensorData';

describe('SensorData', () => {
  const sensors = [
    { id: '1', name: 'Hall motion', active: true, location: 'First floor' },
    { id: '2', name: 'Garage motion', active: false, isolated: true },
  ];

  it('lists sensors and active count', () => {
    render(<SensorData sensors={sensors} />);

    expect(screen.getByText('Hall motion')).toBeInTheDocument();
    expect(screen.getByText('Garage motion')).toBeInTheDocument();
    expect(screen.getByTestId('sensor-active-count')).toHaveTextContent('1 Active');
    expect(screen.getByText('Motion')).toBeInTheDocument();
    expect(screen.getByText('Idle')).toBeInTheDocument();
    expect(screen.getByText('Isolated')).toBeInTheDocument();
  });

  it('shows empty state when no sensors', () => {
    render(<SensorData sensors={[]} />);

    expect(screen.getByTestId('sensor-empty')).toHaveTextContent('No sensors configured.');
  });
});

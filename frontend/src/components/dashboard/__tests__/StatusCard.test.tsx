import { render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { StatusCard } from '../StatusCard';

describe('StatusCard', () => {
  it('renders security score and secure label', () => {
    render(<StatusCard securityScore={92} overallStatus="secure" />);

    expect(screen.getByLabelText('Security score')).toHaveTextContent('92');
    expect(screen.getByTestId('status-label')).toHaveTextContent('Secure');
    expect(screen.getByTestId('status-card')).toBeInTheDocument();
  });

  it('shows critical status when posture is critical', () => {
    render(<StatusCard securityScore={41} overallStatus="critical" title="Hub status" />);

    expect(screen.getByText('Hub status')).toBeInTheDocument();
    expect(screen.getByTestId('status-label')).toHaveTextContent('Critical');
  });

  it('shows warning status', () => {
    render(<StatusCard securityScore={72} overallStatus="warning" />);

    expect(screen.getByTestId('status-label')).toHaveTextContent('Warning');
  });
});

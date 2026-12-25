import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { ThreatDetection } from '../ThreatDetection';

describe('ThreatDetection', () => {
  it('renders nothing when not visible', () => {
    const { container } = render(
      <ThreatDetection visible={false} critical message="Hidden threat" />,
    );

    expect(container).toBeEmptyDOMElement();
  });

  it('shows alert banner with message when visible', () => {
    render(
      <ThreatDetection
        visible
        critical={false}
        message="Security alerts require review."
      />,
    );

    const alert = screen.getByRole('alert');
    expect(alert).toHaveTextContent('Security alerts require review.');
    expect(screen.getByTestId('threat-detection')).toBeInTheDocument();
  });

  it('calls onViewDetails when button is clicked', async () => {
    const user = userEvent.setup();
    const onViewDetails = vi.fn();

    render(
      <ThreatDetection
        visible
        critical
        message="Critical issue detected"
        onViewDetails={onViewDetails}
      />,
    );

    await user.click(screen.getByRole('button', { name: /view details/i }));
    expect(onViewDetails).toHaveBeenCalledOnce();
  });
});

import { render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { QosStackedPipe } from '@/components/admin/telemetry/QosStackedPipe';

describe('QosStackedPipe', () => {
  it.each([
    { name: 'idle', counts: [0, 0, 0], widths: [0, 0, 0], percentages: [0, 0, 0] },
    { name: 'only P0', counts: [7, 0, 0], widths: [320, 0, 0], percentages: [100, 0, 0] },
    { name: 'only P1', counts: [0, 7, 0], widths: [0, 320, 0], percentages: [0, 100, 0] },
    { name: 'only P2', counts: [0, 0, 7], widths: [0, 0, 320], percentages: [0, 0, 100] },
    { name: 'mixed lanes', counts: [1, 2, 1], widths: [80, 160, 80], percentages: [25, 50, 25] },
    {
      name: 'fractional shares without bulk work',
      counts: [1, 2, 0],
      widths: [320 / 3, (320 * 2) / 3, 0],
      percentages: [33, 67, 0],
    },
    {
      name: 'fractional shares across all lanes',
      counts: [1, 1, 1],
      widths: [320 / 3, 320 / 3, 320 / 3],
      percentages: [33, 33, 33],
    },
  ])('renders consistent geometry and legend for $name', ({ counts, widths, percentages }) => {
    const [p0, p1, p2] = counts;
    render(<QosStackedPipe qos={{ p0, p1, p2, credit_stalls: 0 }} />);

    expect(screen.queryByText(/^\d+(\.\d+)?%$/)).toBeNull();
    const [background, ...lanes] = screen.getByRole('img').querySelectorAll('rect');
    expect(background).toHaveAttribute('class', 'fill-soft');
    expect(background).toHaveAttribute('width', '320');
    expect(lanes).toHaveLength(3);

    let offset = 0;
    lanes.forEach((lane, i) => {
      expect(lane).toHaveAttribute('width');
      expect(lane).toHaveAttribute('x');
      const width = Number(lane.getAttribute('width'));
      if (widths[i] === 0) {
        expect(width).toBe(0);
      } else {
        expect(width).toBeCloseTo(widths[i]);
      }
      expect(Number(lane.getAttribute('x'))).toBeCloseTo(offset);
      offset += width;
    });
    expect(offset).toBeCloseTo(p0 + p1 + p2 === 0 ? 0 : 320);

    expect(screen.getAllByText(/^\(\d+%\)$/).map((el) => el.textContent)).toEqual(
      percentages.map((pct) => `(${pct}%)`),
    );
  });
});

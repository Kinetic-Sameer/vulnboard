import { describe, expect, it } from 'vitest';
import { act } from 'react';
import type { RiskSummary } from '@vulnboard/contracts';
import { mount } from './remote';

// Lets React flush updates synchronously in tests.
(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

const summary = (critical: number): RiskSummary => ({
  projectId: 'p1',
  bySeverity: { critical, high: 3, medium: 2, low: 0, info: 1 },
  byStatus: { new: 4, triaged: 2, in_progress: 1, fixed: 5, accepted_risk: 1, false_positive: 0 },
  overdue: 1,
  dueThisWeek: 2,
  exploited: 1,
  medianDaysToFix: 9.5,
  generatedAt: '2026-12-01T00:00:00.000Z',
});

describe('risk-summary remote', () => {
  it('honours the mount contract: render, update, unmount', () => {
    const host = document.createElement('div');
    const el = document.createElement('div');
    host.append(el);

    let handle!: ReturnType<typeof mount>;
    act(() => {
      handle = mount(el, { summary: summary(1), findingsHref: '/app/findings' });
    });
    expect(el.textContent).toContain('Open findings by severity 7');
    expect(host.querySelector('style')).not.toBeNull();
    expect(el.querySelector('a')?.getAttribute('href')).toBe('/app/findings');

    act(() => handle.update({ summary: summary(4) }));
    expect(el.textContent).toContain('Open findings by severity 10');
    expect(el.querySelector('a')).toBeNull();

    act(() => handle.unmount());
    expect(el.childElementCount).toBe(0);
    expect(host.querySelector('style')).toBeNull();
  });

  it('describes the status split for screen readers', () => {
    const el = document.createElement('div');
    document.body.append(el);
    act(() => {
      mount(el, { summary: summary(0) });
    });
    expect(el.querySelector('[role="img"]')?.getAttribute('aria-label')).toBe(
      'Open: 7, Fixed: 5, Risk accepted: 1, False positive: 0',
    );
  });
});

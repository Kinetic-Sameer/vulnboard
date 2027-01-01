import type { RiskSummary } from './risk-summary.js';

/**
 * Contract every micro-frontend remote implements. The host gives it an element
 * and props, and gets back handles to push new props and to tear it down.
 */
export interface RemoteHandle<P> {
  update(props: P): void;
  unmount(): void;
}
export type MountFn<P> = (element: HTMLElement, props: P) => RemoteHandle<P>;

export interface RiskSummaryProps {
  summary: RiskSummary;
  /** Optional: where "View findings" links point in the host app. */
  findingsHref?: string;
  theme?: 'light' | 'dark';
}

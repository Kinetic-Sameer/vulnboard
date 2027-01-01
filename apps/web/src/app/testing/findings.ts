import type { Exploitability, Finding } from '@vulnboard/contracts';

export const NOTHING_KNOWN: Exploitability = {
  exploited: false,
  ransomware: false,
  epssScore: null,
  epssPercentile: null,
  checkedAt: null,
};

/** A finding for tests. Pass only what the test is about. */
export function makeFinding(overrides: Partial<Finding> = {}): Finding {
  return {
    id: 'finding-1',
    projectId: 'project-1',
    source: 'trivy',
    ruleId: 'CVE-2024-0001',
    title: 'A vulnerable package',
    description: '',
    severity: 'high',
    cvssScore: 7.5,
    cve: 'CVE-2024-0001',
    cwe: null,
    component: 'package@1.0.0',
    location: null,
    fixAvailable: null,
    status: 'new',
    assignee: null,
    firstSeen: '2026-12-29T09:00:00Z',
    lastSeen: '2026-12-29T09:00:00Z',
    dueAt: null,
    resolvedAt: null,
    overdue: false,
    exploitability: NOTHING_KNOWN,
    ...overrides,
  };
}

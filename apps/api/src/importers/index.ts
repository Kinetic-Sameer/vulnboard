import type { ScanSource } from '@vulnboard/contracts';
import { parseNpmAudit } from './npm-audit.js';
import { parseTrivy } from './trivy.js';
import { parseZap } from './zap.js';
import type { NormalisedFinding } from './types.js';

/** Reports that hold their findings. A package-lock.json does not: see the dependency scan service. */
export type ReportSource = Exclude<ScanSource, 'osv'>;

export function parseReport(source: ReportSource, input: unknown): NormalisedFinding[] {
  switch (source) {
    case 'npm-audit':
      return parseNpmAudit(input);
    case 'zap':
      return parseZap(input);
    case 'trivy':
      return parseTrivy(input);
  }
}

export { detectSource } from '@vulnboard/contracts';

export { fingerprint, MAX_FINDINGS_PER_REPORT, ReportFormatError, type NormalisedFinding } from './types.js';

import type { ScanSource } from '@vulnboard/contracts';
import { parseNpmAudit } from './npm-audit.js';
import { parseTrivy } from './trivy.js';
import { parseZap } from './zap.js';
import { MAX_FINDINGS_PER_REPORT, ReportFormatError, type NormalisedFinding } from './types.js';

const PARSERS: Record<ScanSource, (input: unknown) => NormalisedFinding[]> = {
  'npm-audit': parseNpmAudit,
  zap: parseZap,
  trivy: parseTrivy,
};

export function parseReport(source: ScanSource, input: unknown): NormalisedFinding[] {
  const findings = PARSERS[source](input);
  if (findings.length > MAX_FINDINGS_PER_REPORT) {
    throw new ReportFormatError(
      `This report has ${findings.length} findings; the limit is ${MAX_FINDINGS_PER_REPORT} per import.`,
    );
  }
  return findings;
}

export { detectSource } from '@vulnboard/contracts';

export { fingerprint, ReportFormatError, type NormalisedFinding } from './types.js';

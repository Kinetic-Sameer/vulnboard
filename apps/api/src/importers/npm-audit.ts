import { z } from 'zod';
import type { Severity } from '@vulnboard/contracts';
import { clampScore, normaliseCwe, ReportFormatError, truncate, type NormalisedFinding } from './types.js';

// npm audit --json (report version 2, npm 7 and later).
const advisory = z.object({
  source: z.union([z.number(), z.string()]).optional(),
  name: z.string(),
  title: z.string().default(''),
  url: z.string().default(''),
  severity: z.string(),
  cwe: z.array(z.string()).default([]),
  cvss: z.object({ score: z.number().optional() }).partial().optional(),
  range: z.string().optional(),
});

const report = z.object({
  auditReportVersion: z.literal(2),
  vulnerabilities: z.record(
    z.string(),
    z.object({
      name: z.string(),
      severity: z.string(),
      via: z.array(z.union([z.string(), advisory])),
      fixAvailable: z.union([z.boolean(), z.object({ name: z.string(), version: z.string() }).partial()]).optional(),
    }),
  ),
});

const SEVERITY: Record<string, Severity> = {
  critical: 'critical',
  high: 'high',
  moderate: 'medium',
  low: 'low',
  info: 'info',
};

export function parseNpmAudit(input: unknown): NormalisedFinding[] {
  const parsed = report.safeParse(input);
  if (!parsed.success) {
    throw new ReportFormatError('This does not look like `npm audit --json` output (report version 2).');
  }
  const findings: NormalisedFinding[] = [];
  for (const vuln of Object.values(parsed.data.vulnerabilities)) {
    // `via` mixes advisories (objects) with names of other vulnerable packages
    // (strings). Only advisories become findings; the strings are the path to them.
    for (const via of vuln.via) {
      if (typeof via === 'string') continue;
      const ghsa = via.url.match(/GHSA-[\w-]+/i)?.[0]?.toUpperCase();
      const fix = vuln.fixAvailable;
      findings.push({
        ruleId: ghsa ?? `npm-${via.source ?? via.title}`,
        title: via.title || `Vulnerability in ${via.name}`,
        description: truncate(
          [`Affects ${via.name}${via.range ? ` ${via.range}` : ''}.`, via.url && `Advisory: ${via.url}`]
            .filter(Boolean)
            .join('\n'),
          4_000,
        ),
        severity: SEVERITY[via.severity] ?? 'info',
        // npm reports 0 when an advisory has no CVSS score; that is "unknown", not "harmless".
        cvssScore: via.cvss?.score ? clampScore(via.cvss.score) : null,
        cwe: normaliseCwe(via.cwe[0]),
        cve: null,
        component: vuln.name,
        location: 'package-lock.json',
        fixAvailable:
          fix === true
            ? 'npm audit fix'
            : fix && typeof fix === 'object' && fix.name
              ? `${fix.name}@${fix.version ?? 'latest'}`
              : null,
      });
    }
  }
  return findings;
}

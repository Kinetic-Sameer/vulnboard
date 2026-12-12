import { z } from 'zod';
import type { Severity } from '@vulnboard/contracts';
import { clampScore, normaliseCwe, ReportFormatError, truncate, type NormalisedFinding } from './types.js';

// trivy fs|image --format json (schema version 2).
const vulnerability = z.object({
  VulnerabilityID: z.string(),
  PkgName: z.string(),
  InstalledVersion: z.string().optional(),
  FixedVersion: z.string().optional(),
  Title: z.string().optional(),
  Description: z.string().optional(),
  Severity: z.string(),
  CweIDs: z.array(z.string()).optional(),
  CVSS: z.record(z.string(), z.object({ V3Score: z.number().optional() }).partial()).optional(),
  PrimaryURL: z.string().optional(),
});

const report = z.object({
  SchemaVersion: z.number(),
  Results: z.array(z.object({ Target: z.string(), Vulnerabilities: z.array(vulnerability).nullish() })).default([]),
});

const SEVERITY: Record<string, Severity> = {
  CRITICAL: 'critical',
  HIGH: 'high',
  MEDIUM: 'medium',
  LOW: 'low',
  UNKNOWN: 'info',
};

/** Prefer the NVD score, then any vendor score, else none. */
function bestScore(cvss: Record<string, { V3Score?: number }> | undefined): number | null {
  if (!cvss) return null;
  const nvd = cvss['nvd']?.V3Score;
  if (nvd !== undefined) return clampScore(nvd);
  for (const entry of Object.values(cvss)) {
    if (entry.V3Score !== undefined) return clampScore(entry.V3Score);
  }
  return null;
}

export function parseTrivy(input: unknown): NormalisedFinding[] {
  const parsed = report.safeParse(input);
  if (!parsed.success) {
    throw new ReportFormatError('This does not look like Trivy JSON output (`--format json`).');
  }
  const findings: NormalisedFinding[] = [];
  for (const result of parsed.data.Results) {
    for (const v of result.Vulnerabilities ?? []) {
      findings.push({
        ruleId: v.VulnerabilityID,
        title: v.Title ?? `${v.VulnerabilityID} in ${v.PkgName}`,
        description: truncate(
          [v.Description, v.PrimaryURL && `Reference: ${v.PrimaryURL}`].filter(Boolean).join('\n\n'),
          4_000,
        ),
        severity: SEVERITY[v.Severity.toUpperCase()] ?? 'info',
        cvssScore: bestScore(v.CVSS),
        cwe: normaliseCwe(v.CweIDs?.[0]),
        cve: v.VulnerabilityID.startsWith('CVE-') ? v.VulnerabilityID : null,
        component: v.InstalledVersion ? `${v.PkgName}@${v.InstalledVersion}` : v.PkgName,
        location: result.Target,
        fixAvailable: v.FixedVersion ? `${v.PkgName}@${v.FixedVersion}` : null,
      });
    }
  }
  return findings;
}

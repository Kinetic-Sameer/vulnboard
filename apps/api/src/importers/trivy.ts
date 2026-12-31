import { z } from 'zod';
import type { Severity } from '@vulnboard/contracts';
import { joinParts, truncate } from '../utils/text.js';
import {
  clampScore,
  MAX_DESCRIPTION_LENGTH,
  normaliseCwe,
  ReportFormatError,
  type NormalisedFinding,
} from './types.js';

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

type Vulnerability = z.infer<typeof vulnerability>;

export function parseTrivy(input: unknown): NormalisedFinding[] {
  const parsed = report.safeParse(input);
  if (!parsed.success) {
    throw new ReportFormatError('This does not look like Trivy JSON output (`--format json`).');
  }
  return parsed.data.Results.flatMap((result) =>
    (result.Vulnerabilities ?? []).map((vulnerability) => toFinding(vulnerability, result.Target)),
  );
}

function toFinding(found: Vulnerability, target: string): NormalisedFinding {
  const id = found.VulnerabilityID;
  return {
    ruleId: id,
    title: found.Title ?? `${id} in ${found.PkgName}`,
    description: describe(found),
    severity: SEVERITY[found.Severity.toUpperCase()] ?? 'info',
    cvssScore: bestScore(found.CVSS),
    cwe: normaliseCwe(found.CweIDs?.[0]),
    cve: id.startsWith('CVE-') ? id : null,
    component: packageAt(found.PkgName, found.InstalledVersion),
    location: target,
    fixAvailable: found.FixedVersion ? packageAt(found.PkgName, found.FixedVersion) : null,
  };
}

function describe({ Description, PrimaryURL }: Vulnerability): string {
  return truncate(joinParts([Description, PrimaryURL && `Reference: ${PrimaryURL}`], '\n\n'), MAX_DESCRIPTION_LENGTH);
}

function packageAt(name: string, version: string | undefined): string {
  return version ? `${name}@${version}` : name;
}

/** Prefer the NVD score, then any vendor score, else none. */
function bestScore(scoresBySource: Vulnerability['CVSS'] = {}): number | null {
  const scores = [scoresBySource['nvd'], ...Object.values(scoresBySource)].map((source) => source?.V3Score);
  const best = scores.find((score) => score !== undefined);
  return best === undefined ? null : clampScore(best);
}

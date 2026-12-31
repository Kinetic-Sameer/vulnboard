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

const vulnerablePackage = z.object({
  name: z.string(),
  severity: z.string(),
  via: z.array(z.union([z.string(), advisory])),
  fixAvailable: z.union([z.boolean(), z.object({ name: z.string(), version: z.string() }).partial()]).optional(),
});

const report = z.object({
  auditReportVersion: z.literal(2),
  vulnerabilities: z.record(z.string(), vulnerablePackage),
});

const SEVERITY: Record<string, Severity> = {
  critical: 'critical',
  high: 'high',
  moderate: 'medium',
  low: 'low',
  info: 'info',
};

type Advisory = z.infer<typeof advisory>;
type VulnerablePackage = z.infer<typeof vulnerablePackage>;

export function parseNpmAudit(input: unknown): NormalisedFinding[] {
  const parsed = report.safeParse(input);
  if (!parsed.success) {
    throw new ReportFormatError('This does not look like `npm audit --json` output (report version 2).');
  }
  return Object.values(parsed.data.vulnerabilities).flatMap((pkg) =>
    advisoriesOf(pkg).map((advisory) => toFinding(advisory, pkg)),
  );
}

/**
 * `via` mixes advisories (objects) with names of other vulnerable packages
 * (strings). Only advisories become findings; the strings are the path to them.
 */
function advisoriesOf(pkg: VulnerablePackage): Advisory[] {
  return pkg.via.filter((via) => typeof via !== 'string');
}

function toFinding(advisory: Advisory, pkg: VulnerablePackage): NormalisedFinding {
  return {
    ruleId: ruleId(advisory),
    title: advisory.title || `Vulnerability in ${advisory.name}`,
    description: describe(advisory),
    severity: SEVERITY[advisory.severity] ?? 'info',
    // npm reports 0 when an advisory has no CVSS score; that is "unknown", not "harmless".
    cvssScore: advisory.cvss?.score ? clampScore(advisory.cvss.score) : null,
    cwe: normaliseCwe(advisory.cwe[0]),
    cve: null,
    component: pkg.name,
    location: 'package-lock.json',
    fixAvailable: describeFix(pkg.fixAvailable),
  };
}

function ruleId(advisory: Advisory): string {
  const githubId = advisory.url.match(/GHSA-[\w-]+/i)?.[0];
  return githubId?.toUpperCase() ?? `npm-${advisory.source ?? advisory.title}`;
}

function describe({ name, range, url }: Advisory): string {
  const affected = range ? `Affects ${name} ${range}.` : `Affects ${name}.`;
  return truncate(joinParts([affected, url && `Advisory: ${url}`], '\n'), MAX_DESCRIPTION_LENGTH);
}

function describeFix(fix: VulnerablePackage['fixAvailable']): string | null {
  if (fix === true) return 'npm audit fix';
  if (!fix || !fix.name) return null;
  return `${fix.name}@${fix.version ?? 'latest'}`;
}

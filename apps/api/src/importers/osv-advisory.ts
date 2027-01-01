import semver from 'semver';
import type { Severity } from '@vulnboard/contracts';
import type { OsvVulnerability, PackageVersion } from '../intel/osv.js';
import { joinParts, truncate } from '../utils/text.js';
import { MAX_DESCRIPTION_LENGTH, normaliseCwe, type NormalisedFinding } from './types.js';

const SEVERITY: Record<string, Severity> = {
  CRITICAL: 'critical',
  HIGH: 'high',
  MODERATE: 'medium',
  LOW: 'low',
};

/** Turns an OSV advisory about an installed package into a finding. */
export function advisoryToFinding(advisory: OsvVulnerability, installed: PackageVersion): NormalisedFinding {
  const fixedVersion = findFixedVersion(advisory, installed);
  return {
    ruleId: advisory.id.toUpperCase(),
    title: advisory.summary || `${advisory.id} in ${installed.name}`,
    description: describe(advisory),
    severity: severityOf(advisory),
    // OSV gives the CVSS vector, not the score.
    cvssScore: null,
    cwe: normaliseCwe(advisory.database_specific.cwe_ids[0]),
    cve: advisory.aliases.find((alias) => alias.startsWith('CVE-')) ?? null,
    component: `${installed.name}@${installed.version}`,
    location: 'package-lock.json',
    fixAvailable: fixedVersion && `${installed.name}@${fixedVersion}`,
  };
}

function severityOf({ id, database_specific }: OsvVulnerability): Severity {
  // Reports of malicious packages carry no severity, but there is nothing worse to have installed.
  if (id.startsWith('MAL-')) return 'critical';
  return SEVERITY[database_specific.severity ?? ''] ?? 'info';
}

function describe({ id, details }: OsvVulnerability): string {
  const reference = `Advisory: https://osv.dev/vulnerability/${id}`;
  // The link goes last, so make room for it first.
  const text = truncate(details, MAX_DESCRIPTION_LENGTH - reference.length - 2);
  return joinParts([text, reference], '\n\n');
}

/** The nearest version above the installed one that has the fix. An advisory can list one for each major version. */
function findFixedVersion({ affected }: OsvVulnerability, installed: PackageVersion): string | null {
  const fixedVersions = affected
    .filter((entry) => entry.package?.ecosystem === 'npm' && entry.package.name === installed.name)
    .flatMap((entry) => entry.ranges)
    .flatMap((range) => range.events)
    .flatMap((event) => semver.valid(event.fixed) ?? []);
  const newer = fixedVersions.filter((version) => semver.gt(version, installed.version));
  return semver.sort(newer)[0] ?? null;
}

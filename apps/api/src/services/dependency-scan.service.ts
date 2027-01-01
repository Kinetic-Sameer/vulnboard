import type { ImportResult } from '@vulnboard/contracts';
import type { Db } from '../db/pool.js';
import { parseLockfile } from '../importers/lockfile.js';
import { advisoryToFinding } from '../importers/osv-advisory.js';
import { ReportFormatError, type NormalisedFinding } from '../importers/types.js';
import type { IntelService } from '../intel/intel.service.js';
import type { PackageVersion } from '../intel/osv.js';
import { HttpError } from '../utils/errors.js';
import { saveFindings, type ImportRequest } from './scans.service.js';

/**
 * Checks every package in a package-lock.json against OSV and imports what it
 * finds. The other reports already hold their findings; this one has to ask.
 */
export async function importLockfile(db: Db, intel: IntelService, request: ImportRequest): Promise<ImportResult> {
  const packages = parseLockfile(request.report);
  if (!packages.public.length) {
    throw new ReportFormatError(
      'This lockfile has no packages from the public npm registry, so there is nothing to check.',
    );
  }
  const findings = await findVulnerabilities(packages.public, intel);
  const result = await saveFindings(db, request, findings);
  return { ...result, packages: { checked: packages.public.length, skipped: packages.otherCount } };
}

async function findVulnerabilities(packages: PackageVersion[], intel: IntelService): Promise<NormalisedFinding[]> {
  const advisories = await intel.osvAdvisories(packages).catch(refuseImport);
  return packages.flatMap((installed, index) =>
    advisories[index]!.filter((advisory) => !advisory.withdrawn).map((advisory) =>
      advisoryToFinding(advisory, installed),
    ),
  );
}

/** Half an answer would look like a clean project, so import nothing. */
function refuseImport(error: unknown): never {
  if (!(error instanceof HttpError)) throw error;
  throw new HttpError(503, 'OSV did not answer for every package, so nothing was imported. Try again in a minute.');
}

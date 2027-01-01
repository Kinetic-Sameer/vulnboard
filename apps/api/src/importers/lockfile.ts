import { z } from 'zod';
import type { PackageVersion } from '../intel/osv.js';
import { ReportFormatError } from './types.js';

const PUBLIC_REGISTRY = 'registry.npmjs.org';
const PACKAGE_FOLDER = 'node_modules/';

const lockedPackage = z.object({
  /** Only there when it differs from the folder, as with `"old-react": "npm:react@17"`. */
  name: z.string().optional(),
  version: z.string().optional(),
  /** Where npm got the package. */
  resolved: z.string().optional(),
  /** A workspace or another local folder. */
  link: z.boolean().default(false),
});

// package-lock.json versions 2 and 3, written by npm 7 and later.
const lockfile = z.object({
  lockfileVersion: z.union([z.literal(2), z.literal(3)]),
  packages: z.record(z.string(), lockedPackage),
});

type LockedPackage = z.infer<typeof lockedPackage>;

export interface LockedPackages {
  /** From the public npm registry, so their names are safe to send to OSV. */
  public: PackageVersion[];
  /** How many came from anywhere else, or do not say where they came from. */
  otherCount: number;
}

/** Lists what a lockfile installs, each version once. Leaves out the project itself, its workspaces and linked folders. */
export function parseLockfile(input: unknown): LockedPackages {
  const parsed = lockfile.safeParse(input);
  if (!parsed.success) {
    throw new ReportFormatError('This does not look like a package-lock.json from npm 7 or later (version 2 or 3).');
  }
  const installed = Object.entries(parsed.data.packages).filter(
    ([path, locked]) => path.includes(PACKAGE_FOLDER) && !locked.link,
  );
  const fromRegistry = installed.filter(([, locked]) => isPublic(locked));
  const others = installed.filter(([, locked]) => !isPublic(locked));
  return { public: listVersions(fromRegistry), otherCount: listVersions(others).length };
}

/** The whole host is compared, so that registry.npmjs.org.example.com does not pass. */
function isPublic({ resolved = '' }: LockedPackage): boolean {
  return URL.canParse(resolved) && new URL(resolved).host === PUBLIC_REGISTRY;
}

function listVersions(installed: [path: string, LockedPackage][]): PackageVersion[] {
  const versions = installed.map(([path, locked]) => ({
    name: locked.name ?? nameFromPath(path),
    version: locked.version ?? '',
  }));
  return [...new Map(versions.map((found) => [`${found.name}@${found.version}`, found])).values()];
}

/** "node_modules/next/node_modules/postcss" holds postcss. */
function nameFromPath(path: string): string {
  return path.slice(path.lastIndexOf(PACKAGE_FOLDER) + PACKAGE_FOLDER.length);
}

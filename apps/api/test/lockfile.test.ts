import { describe, expect, it } from 'vitest';
import { parseLockfile } from '../src/importers/lockfile.js';
import { advisoryToFinding } from '../src/importers/osv-advisory.js';
import { ReportFormatError } from '../src/importers/index.js';
import type { OsvVulnerability } from '../src/intel/osv.js';
import { fixture } from './intel-fakes.js';

const fromNpm = (name: string, version: string, more = {}) => ({
  version,
  resolved: `https://registry.npmjs.org/${name}/-/${name}-${version}.tgz`,
  ...more,
});
const lockfile = (packages: object, lockfileVersion = 3) => ({ name: 'app', lockfileVersion, packages });

describe('reading a lockfile', () => {
  it('lists nested and scoped packages, and each version once', () => {
    const { public: packages } = parseLockfile(
      lockfile({
        '': { version: '1.0.0' },
        'node_modules/ms': fromNpm('ms', '2.1.3'),
        'node_modules/debug/node_modules/ms': fromNpm('ms', '2.0.0'),
        'node_modules/send/node_modules/ms': fromNpm('ms', '2.1.3'),
        'node_modules/@scope/a': fromNpm('@scope/a', '1.0.0'),
      }),
    );
    expect(packages).toEqual([
      { name: 'ms', version: '2.1.3' },
      { name: 'ms', version: '2.0.0' },
      { name: '@scope/a', version: '1.0.0' },
    ]);
  });

  it('uses the real name of a package installed under another one', () => {
    const { public: packages } = parseLockfile(
      lockfile({ 'node_modules/old-react': fromNpm('react', '17.0.2', { name: 'react' }) }),
    );
    expect(packages).toEqual([{ name: 'react', version: '17.0.2' }]);
  });

  it('leaves out the project, its workspaces and linked folders', () => {
    const packages = parseLockfile(
      lockfile({
        '': { version: '1.0.0' },
        'packages/ui': { version: '1.0.0' },
        'node_modules/@app/ui': { resolved: 'packages/ui', link: true },
      }),
    );
    expect(packages).toEqual({ public: [], otherCount: 0 });
  });

  it.each([
    ['another registry', 'https://npm.example.com/secret/-/secret-1.0.0.tgz'],
    ['a host that only looks like npm', 'https://registry.npmjs.org.example.com/secret-1.0.0.tgz'],
    ['a git repository', 'git+ssh://git@github.com/example/secret.git#abc'],
    ['a local file', 'file:vendor/secret-1.0.0.tgz'],
    ['an unknown place', undefined],
  ])('counts a package from %s, but does not name it', (_from, resolved) => {
    const packages = parseLockfile(lockfile({ 'node_modules/secret': { version: '1.0.0', resolved } }));
    expect(packages).toEqual({ public: [], otherCount: 1 });
  });

  it('reads version 2, and refuses version 1 and other files', () => {
    expect(parseLockfile(lockfile({}, 2))).toEqual({ public: [], otherCount: 0 });
    expect(() => parseLockfile({ lockfileVersion: 1, dependencies: {} })).toThrow(ReportFormatError);
    expect(() => parseLockfile([])).toThrow(ReportFormatError);
  });
});

describe('turning an OSV advisory into a finding', () => {
  const advisories: OsvVulnerability[] = fixture('osv-lockfile').advisories;
  const lodash = advisories.find((advisory) => advisory.id === 'GHSA-35jh-r3h4-6jhm')!;

  const withFixes = (...fixed: string[]): OsvVulnerability => ({
    ...lodash,
    affected: [
      { package: { name: 'other', ecosystem: 'npm' }, ranges: [{ type: 'SEMVER', events: [{ fixed: '4.17.99' }] }] },
      {
        package: { name: 'lodash', ecosystem: 'npm' },
        ranges: fixed.map((version) => ({ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: version }] })),
      },
    ],
  });
  const fixFor = (advisory: OsvVulnerability, version: string) =>
    advisoryToFinding(advisory, { name: 'lodash', version }).fixAvailable;

  it('maps severity, CVE, weakness and fixed version', () => {
    expect(advisoryToFinding(lodash, { name: 'lodash', version: '4.17.20' })).toMatchObject({
      ruleId: 'GHSA-35JH-R3H4-6JHM',
      title: 'Command Injection in lodash',
      severity: 'high',
      cve: 'CVE-2021-23337',
      cwe: 'CWE-77',
      component: 'lodash@4.17.20',
      location: 'package-lock.json',
      fixAvailable: 'lodash@4.17.21',
    });
  });

  it('picks the nearest fix above the installed version', () => {
    const advisory = withFixes('5.0.2', '3.10.2', '4.17.100', '4.17.21');
    expect(fixFor(advisory, '4.17.20')).toBe('lodash@4.17.21');
    expect(fixFor(advisory, '4.17.21-beta.1')).toBe('lodash@4.17.21');
    expect(fixFor(advisory, '4.17.30')).toBe('lodash@4.17.100');
  });

  it('says so when there is no fix', () => {
    expect(fixFor(withFixes(), '4.17.20')).toBeNull();
    expect(fixFor(withFixes('3.10.2'), '4.17.20')).toBeNull();
  });

  it('treats a malicious package as critical', () => {
    const malware = { ...lodash, id: 'MAL-2026-1', database_specific: { cwe_ids: [] } };
    expect(advisoryToFinding(malware, { name: 'lodash', version: '4.17.20' }).severity).toBe('critical');
  });
});

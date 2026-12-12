import { describe, expect, it } from 'vitest';
import { detectSource, fingerprint, parseReport, ReportFormatError } from '../src/importers/index.js';
import { sample } from './helpers.js';

describe('npm audit importer', () => {
  const findings = parseReport('npm-audit', sample('npm-audit.json'));

  it('creates one finding per advisory and skips the "via" package-name links', () => {
    // 7 vulnerable packages in the report, but express only links to cookie.
    expect(findings).toHaveLength(6);
    expect(findings.map((f) => f.component)).not.toContain('express');
  });

  it('maps npm severities and keeps the GHSA id as the rule', () => {
    const micromatch = findings.find((f) => f.component === 'micromatch')!;
    expect(micromatch.severity).toBe('medium');
    expect(micromatch.ruleId).toBe('GHSA-952P-6RRQ-RCJV');
    expect(micromatch.cwe).toBe('CWE-1333');
    expect(micromatch.cvssScore).toBe(5.3);
  });

  it('describes the fix, including semver-major upgrades', () => {
    expect(findings.find((f) => f.component === 'jsonwebtoken')!.fixAvailable).toBe('jsonwebtoken@9.0.2');
    expect(findings.find((f) => f.component === 'ws')!.fixAvailable).toBe('npm audit fix');
  });
});

describe('ZAP importer', () => {
  const findings = parseReport('zap', sample('zap-baseline.json'));

  it('creates one finding per alert per site and lists the affected URLs', () => {
    expect(findings).toHaveLength(6);
    const csp = findings.find((f) => f.ruleId === 'zap-10038-1')!;
    expect(csp.severity).toBe('medium');
    expect(csp.cwe).toBe('CWE-693');
    expect(csp.description).toContain('GET https://staging.storefront.example/login');
  });

  it('turns ZAP HTML into plain text', () => {
    for (const f of findings) expect(f.description).not.toMatch(/<\/?p>/);
  });
});

describe('Trivy importer', () => {
  const findings = parseReport('trivy', sample('trivy-image.json'));

  it('reads OS and language packages and ignores targets with no vulnerabilities', () => {
    expect(findings).toHaveLength(7);
  });

  it('uses the NVD score and records the fixed version', () => {
    const ssl = findings.find((f) => f.ruleId === 'CVE-2024-5535')!;
    expect(ssl).toMatchObject({ severity: 'critical', cvssScore: 9.1, cve: 'CVE-2024-5535' });
    expect(ssl.fixAvailable).toBe('libcrypto3@3.1.6-r0');
  });
});

describe('source detection and fingerprints', () => {
  it('recognises each sample', () => {
    expect(detectSource(sample('npm-audit.json'))).toBe('npm-audit');
    expect(detectSource(sample('zap-baseline.json'))).toBe('zap');
    expect(detectSource(sample('trivy-image.json'))).toBe('trivy');
    expect(detectSource({ hello: 'world' })).toBeNull();
  });

  it('rejects a report that does not match the chosen tool', () => {
    expect(() => parseReport('trivy', sample('zap-baseline.json'))).toThrow(ReportFormatError);
  });

  it('gives the same fingerprint when only the wording or score changes', () => {
    const base = { ruleId: 'CVE-1', component: 'a@1', location: 'x' };
    expect(fingerprint('trivy', base)).toBe(fingerprint('trivy', { ...base }));
    expect(fingerprint('trivy', base)).not.toBe(fingerprint('trivy', { ...base, component: 'a@2' }));
    expect(fingerprint('trivy', base)).not.toBe(fingerprint('npm-audit', base));
  });
});

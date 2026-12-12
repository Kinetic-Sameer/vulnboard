import { z } from 'zod';
import type { Severity } from '@vulnboard/contracts';
import { normaliseCwe, ReportFormatError, stripHtml, truncate, type NormalisedFinding } from './types.js';

// OWASP ZAP "Traditional JSON" report.
const alert = z.object({
  pluginid: z.string(),
  alertRef: z.string().optional(),
  alert: z.string().optional(),
  name: z.string().optional(),
  riskcode: z.string(),
  desc: z.string().default(''),
  solution: z.string().default(''),
  cweid: z.string().optional(),
  instances: z.array(z.object({ uri: z.string(), method: z.string().optional() })).default([]),
});

const report = z.object({
  site: z.array(z.object({ '@name': z.string(), alerts: z.array(alert).default([]) })),
});

const RISK: Record<string, Severity> = { '3': 'high', '2': 'medium', '1': 'low', '0': 'info' };

export function parseZap(input: unknown): NormalisedFinding[] {
  const parsed = report.safeParse(input);
  if (!parsed.success) {
    throw new ReportFormatError('This does not look like a ZAP "Traditional JSON" report.');
  }
  const findings: NormalisedFinding[] = [];
  for (const site of parsed.data.site) {
    for (const a of site.alerts) {
      const uris = [...new Set(a.instances.map((i) => `${i.method ?? 'GET'} ${i.uri}`))];
      const shown = uris.slice(0, 10).join('\n');
      const more = uris.length > 10 ? `\n...and ${uris.length - 10} more` : '';
      findings.push({
        // One finding per alert type per site; the affected URLs go in the description.
        ruleId: `zap-${a.alertRef ?? a.pluginid}`,
        title: a.alert ?? a.name ?? `ZAP alert ${a.pluginid}`,
        description: truncate(
          [stripHtml(a.desc), a.solution && `Fix: ${stripHtml(a.solution)}`, uris.length && `Seen on:\n${shown}${more}`]
            .filter(Boolean)
            .join('\n\n'),
          4_000,
        ),
        severity: RISK[a.riskcode] ?? 'info',
        cvssScore: null,
        cwe: normaliseCwe(a.cweid),
        cve: null,
        component: null,
        location: site['@name'],
        fixAvailable: null,
      });
    }
  }
  return findings;
}

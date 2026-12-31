import { z } from 'zod';
import type { Severity } from '@vulnboard/contracts';
import { joinParts, stripHtml, truncate } from '../utils/text.js';
import { MAX_DESCRIPTION_LENGTH, normaliseCwe, ReportFormatError, type NormalisedFinding } from './types.js';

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

const MAX_URLS_SHOWN = 10;

type Alert = z.infer<typeof alert>;

export function parseZap(input: unknown): NormalisedFinding[] {
  const parsed = report.safeParse(input);
  if (!parsed.success) {
    throw new ReportFormatError('This does not look like a ZAP "Traditional JSON" report.');
  }
  return parsed.data.site.flatMap((site) => site.alerts.map((alert) => toFinding(alert, site['@name'])));
}

/** One finding per alert type per site; the affected URLs go in the description. */
function toFinding(alert: Alert, siteName: string): NormalisedFinding {
  return {
    ruleId: `zap-${alert.alertRef ?? alert.pluginid}`,
    title: alert.alert ?? alert.name ?? `ZAP alert ${alert.pluginid}`,
    description: describe(alert),
    severity: RISK[alert.riskcode] ?? 'info',
    cvssScore: null,
    cwe: normaliseCwe(alert.cweid),
    cve: null,
    component: null,
    location: siteName,
    fixAvailable: null,
  };
}

function describe({ desc, solution, instances }: Alert): string {
  const parts = [stripHtml(desc), solution && `Fix: ${stripHtml(solution)}`, describeUrls(instances)];
  return truncate(joinParts(parts, '\n\n'), MAX_DESCRIPTION_LENGTH);
}

function describeUrls(instances: Alert['instances']): string | null {
  const urls = [...new Set(instances.map(({ method, uri }) => `${method ?? 'GET'} ${uri}`))];
  if (!urls.length) return null;
  const hidden = urls.length - MAX_URLS_SHOWN;
  const shown = urls.slice(0, MAX_URLS_SHOWN);
  return joinParts(['Seen on:', ...shown, hidden > 0 && `...and ${hidden} more`], '\n');
}

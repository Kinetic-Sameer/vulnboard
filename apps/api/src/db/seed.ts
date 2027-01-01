import { readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { PwnedPasswords } from '../auth/pwned-passwords.js';
import type { ReportSource } from '../importers/index.js';
import { pino } from 'pino';
import { createPool } from './pool.js';
import { runMigrations } from './migrations.js';
import { createProject } from '../services/projects.service.js';
import { createUser } from '../services/users.service.js';
import { importReport } from '../services/scans.service.js';

/**
 * Demo data: three users (one per role), one project and the sample reports
 * in /samples. Safe to run twice: it stops if the admin already exists.
 *
 * `--reset` wipes the database first. The public demo runs it every night.
 * It only works when DEMO_MODE=true, so it cannot be run against real data by
 * mistake.
 */
const reset = process.argv.includes('--reset');
const isPublicDemo = process.env.DEMO_MODE === 'true';
if (reset && !isPublicDemo) {
  console.error('--reset only runs with DEMO_MODE=true.');
  process.exit(1);
}
const url = process.env.DATABASE_URL;
const password = process.env.DEMO_PASSWORD;
if (!url || !password || password.length < 12) {
  console.error('Set DATABASE_URL and DEMO_PASSWORD (12+ characters) before seeding.');
  process.exit(1);
}

const SAMPLE_REPORTS: [ReportSource, string][] = [
  ['npm-audit', 'npm-audit.json'],
  ['zap', 'zap-baseline.json'],
  ['trivy', 'trivy-image.json'],
];
const samples = fileURLToPath(new URL('../../../../samples/', import.meta.url));
const db = createPool(url);

try {
  if (reset) {
    await db.query('DROP SCHEMA public CASCADE; CREATE SCHEMA public;');
    console.log('Demo database wiped.');
  }
  await runMigrations(db);
  if (await hasDemoData()) console.log('Demo data already present, nothing to do.');
  else await addDemoData(password);
} finally {
  await db.end();
}

async function hasDemoData(): Promise<boolean> {
  const { rowCount } = await db.query("SELECT 1 FROM users WHERE email = 'admin@vulnboard.local'");
  return Boolean(rowCount);
}

async function addDemoData(password: string): Promise<void> {
  // Everyone knows the public demo's password, so only check it anywhere else.
  if (!isPublicDemo) await new PwnedPasswords(pino(), { fetch }).refuseBreached(password);
  const admin = await createUser(db, { email: 'admin@vulnboard.local', name: 'Alex Admin', role: 'admin', password });
  await createUser(db, { email: 'triager@vulnboard.local', name: 'Tara Triager', role: 'triager', password });
  await createUser(db, { email: 'viewer@vulnboard.local', name: 'Vic Viewer', role: 'viewer', password });
  const project = await createProject(db, {
    name: 'Storefront web app',
    repoUrl: 'https://github.com/Kinetic-Sameer/vulnboard',
  });

  for (const [source, fileName] of SAMPLE_REPORTS) {
    const report = JSON.parse(await readFile(samples + fileName, 'utf8'));
    const result = await importReport(db, { projectId: project.id, source, fileName, report, importedBy: admin.id });
    console.log(`${fileName}: ${result.created} findings`);
  }
  await addDemoHistory(admin.id);
  console.log('Seeded. Sign in as admin@vulnboard.local, triager@vulnboard.local or viewer@vulnboard.local.');
}

/**
 * Gives the demo board some history so it is not a wall of "new" cards:
 * a few findings in each column, two overdue and some fixed last month.
 */
async function addDemoHistory(adminId: string) {
  const triager = (await db.query<{ id: string }>("SELECT id FROM users WHERE email = 'triager@vulnboard.local'"))
    .rows[0]!.id;
  const move = (titleLike: string, status: string, daysAgo?: { seen: number; resolved: number }) =>
    db.query(
      `UPDATE findings SET status = $2::finding_status, assignee_id = $3,
              first_seen  = CASE WHEN $4::int IS NULL THEN first_seen ELSE now() - make_interval(days => $4::int) END,
              resolved_at = CASE WHEN $2 IN ('fixed', 'accepted_risk', 'false_positive')
                                 THEN now() - make_interval(days => coalesce($5::int, 0)) END
        WHERE title ILIKE $1`,
      [titleLike, status, triager, daysAgo?.seen ?? null, daysAgo?.resolved ?? null],
    );
  await move('%Cross Site Scripting%', 'in_progress');
  await move('%SSL_select_next_proto%', 'in_progress');
  await move('%Content Security Policy%', 'triaged');
  await move('%Anti-clickjacking%', 'triaged');
  await move('%Timestamp Disclosure%', 'false_positive');
  await move('%micromatch%', 'fixed', { seen: 40, resolved: 28 });
  await move('%busybox%', 'fixed', { seen: 35, resolved: 20 });
  // Two high-severity findings that have been sitting too long.
  await db.query(
    `UPDATE findings SET first_seen = now() - interval '41 days', due_at = now() - interval '11 days'
      WHERE title ILIKE '%path-to-regexp%' AND status = 'new'`,
  );
  await db.query(
    `INSERT INTO finding_events (finding_id, actor_id, type, from_status, to_status, note)
     SELECT id, $1, 'status_changed', 'new', status, 'Demo history'
       FROM findings WHERE status <> 'new'`,
    [adminId],
  );
}

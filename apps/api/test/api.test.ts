import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import request from 'supertest';
import type { Finding, ImportResult, Page, RiskSummary } from '@vulnboard/contracts';
import { ORIGIN, PASSWORD, sample, setupTestApp } from './helpers.js';

let ctx: Awaited<ReturnType<typeof setupTestApp>>;

beforeAll(async () => {
  ctx = await setupTestApp();
});
afterAll(async () => {
  await ctx.db.end();
});

const importSample = async (file: string) => {
  const agent = await ctx.as('triager');
  return agent
    .post(`/api/projects/${ctx.project.id}/scans`)
    .set('Origin', ORIGIN)
    .send({ fileName: file, report: sample(file) });
};

describe('authentication', () => {
  it('sets an httpOnly, SameSite=Strict session cookie on login', async () => {
    const res = await request(ctx.app)
      .post('/api/auth/login')
      .set('Origin', ORIGIN)
      .send({ email: 'Viewer@Test.local', password: PASSWORD });
    expect(res.status).toBe(200);
    const cookie = res.headers['set-cookie']?.[0] ?? '';
    expect(cookie).toMatch(/HttpOnly/);
    expect(cookie).toMatch(/SameSite=Strict/);
    expect(res.body).not.toHaveProperty('password_hash');
  });

  it('gives the same answer for an unknown email and a wrong password', async () => {
    const unknown = await request(ctx.app)
      .post('/api/auth/login')
      .set('Origin', ORIGIN)
      .send({ email: 'nobody@test.local', password: 'whatever' });
    const wrong = await request(ctx.app)
      .post('/api/auth/login')
      .set('Origin', ORIGIN)
      .send({ email: 'viewer@test.local', password: 'wrong password' });
    expect(unknown.status).toBe(401);
    expect(wrong.status).toBe(401);
    expect(unknown.body).toEqual(wrong.body);
  });

  it('refuses API calls without a session', async () => {
    expect((await request(ctx.app).get('/api/findings')).status).toBe(401);
  });

  it('refuses state-changing requests from another origin', async () => {
    const agent = await ctx.as('triager');
    const res = await agent
      .post(`/api/projects/${ctx.project.id}/scans`)
      .set('Origin', 'https://evil.example')
      .send({ fileName: 'x.json', report: sample('npm-audit.json') });
    expect(res.status).toBe(403);
  });
});

describe('importing scans', () => {
  it('imports a report and detects the tool from its shape', async () => {
    const res = await importSample('npm-audit.json');
    expect(res.status).toBe(201);
    expect(res.body as ImportResult).toMatchObject({ source: 'npm-audit', parsed: 6, created: 6, updated: 0 });
  });

  it('does not duplicate findings when the same report is imported again', async () => {
    const res = await importSample('npm-audit.json');
    expect(res.body as ImportResult).toMatchObject({ created: 0, updated: 6, reopened: 0 });
  });

  it('rejects a file it cannot recognise', async () => {
    const agent = await ctx.as('triager');
    const res = await agent
      .post(`/api/projects/${ctx.project.id}/scans`)
      .set('Origin', ORIGIN)
      .send({ fileName: 'notes.json', report: { hello: 'world' } });
    expect(res.status).toBe(422);
  });

  it('does not let a viewer import', async () => {
    const agent = await ctx.as('viewer');
    const res = await agent
      .post(`/api/projects/${ctx.project.id}/scans`)
      .set('Origin', ORIGIN)
      .send({ fileName: 'x.json', report: sample('npm-audit.json') });
    expect(res.status).toBe(403);
  });
});

describe('triage workflow', () => {
  let finding: Finding;

  beforeAll(async () => {
    const agent = await ctx.as('viewer');
    const page = (await agent.get('/api/findings').query({ q: 'axios' })).body as Page<Finding>;
    finding = page.items[0]!;
  });

  it('lists findings with filters and puts the most severe first', async () => {
    const agent = await ctx.as('viewer');
    const res = await agent.get('/api/findings').query({ severity: 'high,medium', sort: 'severity' });
    const page = res.body as Page<Finding>;
    expect(page.total).toBe(5);
    expect(page.items[0]!.severity).toBe('high');
    expect(page.items.at(-1)!.severity).toBe('medium');
  });

  it('treats search text literally, not as a LIKE pattern', async () => {
    const agent = await ctx.as('viewer');
    const page = (await agent.get('/api/findings').query({ q: '%' })).body as Page<Finding>;
    expect(page.total).toBe(0);
  });

  it('sets a due date from the SLA policy on import', () => {
    const days = (Date.parse(finding.dueAt!) - Date.parse(finding.firstSeen)) / 86_400_000;
    expect(Math.round(days)).toBe(30); // high severity
  });

  it('moves a finding through the allowed statuses and records each step', async () => {
    const agent = await ctx.as('triager');
    for (const status of ['triaged', 'in_progress', 'fixed'] as const) {
      const res = await agent.patch(`/api/findings/${finding.id}`).set('Origin', ORIGIN).send({ status });
      expect(res.status).toBe(200);
    }
    const detail = (await agent.get(`/api/findings/${finding.id}`)).body;
    expect(detail.status).toBe('fixed');
    expect(detail.resolvedAt).not.toBeNull();
    expect(detail.events.filter((e: { type: string }) => e.type === 'status_changed')).toHaveLength(3);
  });

  it('rejects a move the workflow does not allow', async () => {
    const agent = await ctx.as('triager');
    const res = await agent.patch(`/api/findings/${finding.id}`).set('Origin', ORIGIN).send({ status: 'in_progress' });
    expect(res.status).toBe(422);
  });

  it('reopens a fixed finding when a later scan reports it again', async () => {
    const res = await importSample('npm-audit.json');
    expect((res.body as ImportResult).reopened).toBe(1);
    const agent = await ctx.as('viewer');
    const detail = (await agent.get(`/api/findings/${finding.id}`)).body;
    expect(detail.status).toBe('new');
    expect(detail.resolvedAt).toBeNull();
    expect(detail.events.at(-1).type).toBe('reopened');
  });

  it('refuses a stale board move instead of overwriting someone else', async () => {
    const agent = await ctx.as('triager');
    const res = await agent
      .patch(`/api/findings/${finding.id}`)
      .set('Origin', ORIGIN)
      .send({ status: 'triaged', expectedStatus: 'in_progress' });
    expect(res.status).toBe(409);
    expect(res.body.details.currentStatus).toBe('new');
  });

  it('needs a reason before a risk can be accepted', async () => {
    const agent = await ctx.as('triager');
    await agent.patch(`/api/findings/${finding.id}`).set('Origin', ORIGIN).send({ status: 'triaged' });
    const without = await agent
      .patch(`/api/findings/${finding.id}`)
      .set('Origin', ORIGIN)
      .send({ status: 'accepted_risk' });
    expect(without.status).toBe(422);
    const withNote = await agent
      .patch(`/api/findings/${finding.id}`)
      .set('Origin', ORIGIN)
      .send({ status: 'accepted_risk', note: 'Only reachable from the internal admin network' });
    expect(withNote.status).toBe(200);
  });

  it('assigns and unassigns, and logs both', async () => {
    const agent = await ctx.as('triager');
    const other = (await agent.get('/api/findings').query({ q: 'ws' })).body.items[0] as Finding;
    await agent.patch(`/api/findings/${other.id}`).set('Origin', ORIGIN).send({ assigneeId: ctx.users.triager.id });
    const res = await agent.patch(`/api/findings/${other.id}`).set('Origin', ORIGIN).send({ assigneeId: null });
    const notes = res.body.events
      .filter((e: { type: string }) => e.type === 'assigned')
      .map((e: { note: string }) => e.note);
    expect(notes).toEqual(['Assigned to Triager', 'Unassigned']);
  });

  it('does not let a viewer change a finding', async () => {
    const agent = await ctx.as('viewer');
    const res = await agent.patch(`/api/findings/${finding.id}`).set('Origin', ORIGIN).send({ status: 'triaged' });
    expect(res.status).toBe(403);
  });
});

describe('risk summary', () => {
  it('counts open findings by severity and status', async () => {
    await importSample('trivy-image.json');
    const agent = await ctx.as('viewer');
    const summary = (await agent.get('/api/summary').query({ projectId: ctx.project.id })).body as RiskSummary;
    expect(summary.bySeverity.critical).toBe(1);
    expect(summary.byStatus.accepted_risk).toBe(1);
    expect(summary.overdue).toBe(0);
  });
});

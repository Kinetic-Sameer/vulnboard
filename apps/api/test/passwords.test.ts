import { Writable } from 'node:stream';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { pino } from 'pino';
import request from 'supertest';
import { PwnedPasswords } from '../src/auth/pwned-passwords.js';
import { createUser } from '../src/services/users.service.js';
import { ORIGIN, PASSWORD, setupTestApp } from './helpers.js';
import { fakeOutside, fixture, recorded, type Answer } from './intel-fakes.js';

const BREACHED = 'password1234';
const NEW_PASSWORD = 'a long and unusual sentence';
// Their SHA-1 hashes, worked out beforehand so that the tests do not repeat the code they check.
const BREACHED_HASH = 'E6B6AFBD6D76BB5D2041542D7D2E3FAC5BB05593';
const NEW_HASH = '4F6B57B812F8138326040DD06978B1067EDB704A';

describe('Pwned Passwords', () => {
  const setup = (answer: Answer = recorded) => {
    const logged: string[] = [];
    const sink = new Writable({
      write(line, _encoding, done) {
        logged.push(String(line));
        done();
      },
    });
    const outside = fakeOutside(answer);
    return { logged, outside, passwords: new PwnedPasswords(pino(sink), outside.deps) };
  };

  it('refuses a password from a breach', async () => {
    await expect(setup().passwords.refuseBreached(BREACHED)).rejects.toThrow('data breach');
  });

  it('allows a password that is not in the list', async () => {
    await expect(setup().passwords.refuseBreached(NEW_PASSWORD)).resolves.toBeUndefined();
  });

  it('does not take a padding line for a match', async () => {
    const padded: Answer = () => new Response(`${NEW_HASH.slice(5)}:0\r\n`);
    await expect(setup(padded).passwords.refuseBreached(NEW_PASSWORD)).resolves.toBeUndefined();
  });

  it('sends 5 characters of the hash and nothing else about the password', async () => {
    const { outside, passwords } = setup();
    await passwords.refuseBreached(BREACHED).catch(() => undefined);
    expect(outside.calls).toHaveLength(1);
    const { url, init } = outside.calls[0]!;
    expect(url.href).toBe(`https://api.pwnedpasswords.com/range/${fixture('pwned-range').prefix}`);
    expect(init.body).toBeUndefined();
    expect(JSON.stringify(init)).not.toContain(BREACHED_HASH.slice(5));
  });

  it.each<[string, Answer]>([
    ['is down', () => new Response('', { status: 503 })],
    ['cannot be reached', () => Promise.reject(new Error('connection refused'))],
    ['answers with something else', () => new Response('<html>')],
  ])('allows and logs the password when the list %s', async (_problem, answer) => {
    const { logged, passwords } = setup(answer);
    await expect(passwords.refuseBreached(BREACHED)).resolves.toBeUndefined();
    const log = logged.join('');
    expect(log).toContain('without a breach check');
    const secrets = [BREACHED, BREACHED_HASH, BREACHED_HASH.slice(0, 5), BREACHED_HASH.slice(5)];
    for (const secret of secrets) expect(log.toUpperCase()).not.toContain(secret.toUpperCase());
  });
});

describe('changing a password', () => {
  const outside = fakeOutside(recorded);
  let ctx: Awaited<ReturnType<typeof setupTestApp>>;
  let email: string;
  let userCount = 0;

  beforeAll(async () => {
    ctx = await setupTestApp(outside.deps);
  });
  afterAll(() => ctx.db.end());
  // Everyone gets their own account, because attempts are counted per user.
  beforeEach(async () => {
    email = `person${++userCount}@test.local`;
    await createUser(ctx.db, { email, name: 'Person', role: 'viewer', password: PASSWORD });
  });

  const signIn = async (password: string) => {
    const agent = request.agent(ctx.app);
    const { status } = await agent.post('/api/auth/login').set('Origin', ORIGIN).send({ email, password });
    return { agent, status };
  };
  const change = (agent: ReturnType<typeof request.agent>, currentPassword: string, newPassword: string) =>
    agent.post('/api/auth/password').set('Origin', ORIGIN).send({ currentPassword, newPassword });

  it('replaces the old password', async () => {
    const { agent } = await signIn(PASSWORD);
    expect((await change(agent, PASSWORD, NEW_PASSWORD)).status).toBe(204);
    expect((await signIn(PASSWORD)).status).toBe(401);
    expect((await signIn(NEW_PASSWORD)).status).toBe(200);
  });

  it.each([
    ['the current password is wrong', 'not my password', NEW_PASSWORD, 422, 'current password is incorrect'],
    ['the new one is breached', PASSWORD, BREACHED, 422, 'data breach'],
    ['the new one is the same', PASSWORD, PASSWORD, 422, 'different'],
    ['the new one is short', PASSWORD, 'short', 400, 'not valid'],
  ])('refuses when %s, and keeps the old one', async (_reason, current, next, status, message) => {
    const { agent } = await signIn(PASSWORD);
    const res = await change(agent, current, next);
    expect(res.status).toBe(status);
    expect(res.body.error).toContain(message);
    expect((await signIn(PASSWORD)).status).toBe(200);
  });

  it('needs a session', async () => {
    expect((await change(request.agent(ctx.app), PASSWORD, NEW_PASSWORD)).status).toBe(401);
  });

  it('stops guessing at the current password after 10 attempts', async () => {
    const { agent } = await signIn(PASSWORD);
    for (let attempt = 0; attempt < 10; attempt++) await change(agent, 'wrong', NEW_PASSWORD);
    expect((await change(agent, PASSWORD, NEW_PASSWORD)).status).toBe(429);
  });
});

describe('the public demo', () => {
  it('does not let anyone change a shared password', async () => {
    const ctx = await setupTestApp(undefined, { DEMO_MODE: true });
    const viewer = await ctx.as('viewer');
    expect((await viewer.get('/api/auth/options')).body).toEqual({ canChangePassword: false });
    const res = await viewer
      .post('/api/auth/password')
      .set('Origin', ORIGIN)
      .send({ currentPassword: PASSWORD, newPassword: NEW_PASSWORD });
    expect(res.status).toBe(403);
    await ctx.db.end();
  });
});

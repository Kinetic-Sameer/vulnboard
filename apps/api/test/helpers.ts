import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { pino } from 'pino';
import request from 'supertest';
import type { Role } from '@vulnboard/contracts';
import { createApp, createServices } from '../src/app.js';
import { loadConfig, type Config } from '../src/config.js';
import { createPool, type Db } from '../src/db/pool.js';
import { runMigrations } from '../src/db/migrations.js';
import { createProject } from '../src/services/projects.service.js';
import { createUser } from '../src/services/users.service.js';
import type { ClientDeps } from '../src/intel/source-client.js';

export const ORIGIN = 'http://localhost:4200';
export const PASSWORD = 'correct horse battery staple';

export function sample(name: string): unknown {
  return JSON.parse(readFileSync(fileURLToPath(new URL(`../../../samples/${name}`, import.meta.url)), 'utf8'));
}

/** Tests never reach the network. A test that needs an outside source passes its own fake. */
const offline: ClientDeps = {
  fetch: async (url) => {
    throw new Error(`Unexpected network call to ${String(url)}`);
  },
  // Retries in the background should not hold up the end of a test.
  sleep: async () => {},
};

/** Fresh schema, three users, one project and a Supertest agent factory. */
export async function setupTestApp(outside: ClientDeps = offline, settings: Partial<Config> = {}) {
  const config = { ...loadConfig(), ...settings };
  // The next line wipes the schema, so only ever run it against a test database.
  const dbName = new URL(config.DATABASE_URL).pathname.slice(1);
  if (!dbName.endsWith('_test')) {
    throw new Error(`Refusing to reset "${dbName}": the test database name must end in _test`);
  }
  const db: Db = createPool(config.DATABASE_URL);
  await db.query('DROP SCHEMA public CASCADE; CREATE SCHEMA public;');
  await runMigrations(db);

  const users = {
    admin: await createUser(db, { email: 'admin@test.local', name: 'Admin', role: 'admin', password: PASSWORD }),
    triager: await createUser(db, {
      email: 'triager@test.local',
      name: 'Triager',
      role: 'triager',
      password: PASSWORD,
    }),
    viewer: await createUser(db, { email: 'viewer@test.local', name: 'Viewer', role: 'viewer', password: PASSWORD }),
  };
  const project = await createProject(db, { name: 'Test project', repoUrl: null });
  const logger = pino({ level: 'silent' });
  const services = createServices(config, db, logger, outside);
  const app = createApp(config, db, logger, services);

  // One signed-in agent per role. Logging in for every test would trip the
  // login rate limiter, which is the limiter doing its job.
  const agents = new Map<Role, ReturnType<typeof request.agent>>();

  /** A Supertest agent signed in as the given role. */
  async function as(role: Role) {
    const cached = agents.get(role);
    if (cached) return cached;
    const agent = request.agent(app);
    const res = await agent
      .post('/api/auth/login')
      .set('Origin', ORIGIN)
      .send({ email: `${role}@test.local`, password: PASSWORD });
    if (res.status !== 200) throw new Error(`Login as ${role} failed: ${res.status}`);
    agents.set(role, agent);
    return agent;
  }

  return { app, enricher: services.enricher, db, users, project, as };
}

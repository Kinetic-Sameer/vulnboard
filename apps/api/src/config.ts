import { z } from 'zod';

// Compose passes an unset variable as an empty string.
const optionalKey = z
  .string()
  .trim()
  .regex(/^[\x21-\x7e]*$/)
  .optional()
  .transform((key) => key || undefined);

const schema = z.object({
  NODE_ENV: z.enum(['development', 'test', 'production']).default('development'),
  PORT: z.coerce.number().int().positive().default(3000),
  DATABASE_URL: z.string().url(),
  // At least 32 characters: it signs the session token.
  JWT_SECRET: z.string().min(32),
  SESSION_HOURS: z.coerce.number().int().min(1).max(72).default(8),
  // Origins allowed to make state-changing requests (comma separated).
  APP_ORIGINS: z.string().default('http://localhost:4200'),
  // Both optional: they only raise the limits of the outside sources.
  NVD_API_KEY: optionalKey,
  GITHUB_TOKEN: optionalKey,
  // The public demo: everyone shares the same accounts, so nobody may change a password.
  DEMO_MODE: z
    .string()
    .optional()
    .transform((value) => value === 'true'),
  LOG_LEVEL: z.enum(['fatal', 'error', 'warn', 'info', 'debug', 'trace', 'silent']).default('info'),
});

export type Config = z.infer<typeof schema> & { appOrigins: string[] };

export function loadConfig(env: NodeJS.ProcessEnv = process.env): Config {
  const parsed = schema.safeParse(env);
  if (!parsed.success) {
    const problems = parsed.error.issues.map((issue) => `${issue.path.join('.')}: ${issue.message}`).join('; ');
    throw new Error(`Invalid configuration: ${problems}`);
  }
  return {
    ...parsed.data,
    appOrigins: parsed.data.APP_ORIGINS.split(',')
      .map((origin) => origin.trim())
      .filter(Boolean),
  };
}

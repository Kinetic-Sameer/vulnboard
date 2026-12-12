process.env.NODE_ENV = 'test';
process.env.DATABASE_URL ??= 'postgres://postgres:postgres@localhost:5432/vulnboard_test';
process.env.JWT_SECRET ??= 'test-secret-that-is-long-enough-for-hs256-signing';
process.env.APP_ORIGINS ??= 'http://localhost:4200';
process.env.LOG_LEVEL ??= 'silent';

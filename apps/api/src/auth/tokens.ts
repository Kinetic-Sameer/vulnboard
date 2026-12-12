import { SignJWT, jwtVerify } from 'jose';
import type { Role } from '@vulnboard/contracts';

export interface SessionClaims {
  sub: string;
  role: Role;
  name: string;
}

export class TokenService {
  private readonly key: Uint8Array;

  constructor(
    secret: string,
    private readonly ttlHours: number,
  ) {
    this.key = new TextEncoder().encode(secret);
  }

  get maxAgeMs(): number {
    return this.ttlHours * 3_600_000;
  }

  sign(claims: SessionClaims): Promise<string> {
    return new SignJWT({ role: claims.role, name: claims.name })
      .setProtectedHeader({ alg: 'HS256' })
      .setSubject(claims.sub)
      .setIssuedAt()
      .setIssuer('vulnboard')
      .setExpirationTime(`${this.ttlHours}h`)
      .sign(this.key);
  }

  async verify(token: string): Promise<SessionClaims | null> {
    try {
      const { payload } = await jwtVerify(token, this.key, { issuer: 'vulnboard', algorithms: ['HS256'] });
      if (typeof payload.sub !== 'string') return null;
      return { sub: payload.sub, role: payload['role'] as Role, name: String(payload['name'] ?? '') };
    } catch {
      return null;
    }
  }
}

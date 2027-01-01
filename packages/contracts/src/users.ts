export const ROLES = ['admin', 'triager', 'viewer'] as const;
export type Role = (typeof ROLES)[number];

const ROLE_RANK: Record<Role, number> = { viewer: 0, triager: 1, admin: 2 };

/** Each role can do everything the roles below it can. */
export function hasRole(role: Role, minimum: Role): boolean {
  return ROLE_RANK[role] >= ROLE_RANK[minimum];
}

export interface User {
  id: string;
  email: string;
  name: string;
  role: Role;
}

export const PASSWORD_MIN_LENGTH = 12;

export interface AccountOptions {
  /** False in the public demo, where everyone shares the same accounts. */
  canChangePassword: boolean;
}

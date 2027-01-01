import { WEAKNESS_GUIDES, type WeaknessGuide } from '../constants/weakness-guide';

/** The guide for a weakness such as "CWE-79", or null when we have not written one. */
export function findWeaknessGuide(cwe: string | null): WeaknessGuide | null {
  return WEAKNESS_GUIDES.find((guide) => guide.cwe === cwe) ?? null;
}

/** The id of a guide on the weaknesses page. */
export function weaknessAnchor(cwe: string): string {
  return cwe.toLowerCase();
}

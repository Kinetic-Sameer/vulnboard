import type { Project } from '@vulnboard/contracts';
import type { Db } from '../db/pool.js';

export async function listProjects(db: Db): Promise<Project[]> {
  const { rows } = await db.query<Project>(
    `SELECT p.id, p.name, p.repo_url AS "repoUrl",
            count(f.id) FILTER (WHERE f.status IN ('new', 'triaged', 'in_progress'))::int AS "openCount"
       FROM projects p
       LEFT JOIN findings f ON f.project_id = p.id
      GROUP BY p.id
      ORDER BY p.name`,
  );
  return rows;
}

export async function createProject(db: Db, project: { name: string; repoUrl: string | null }): Promise<Project> {
  const { rows } = await db.query<Project>(
    `INSERT INTO projects (name, repo_url) VALUES ($1, $2)
     RETURNING id, name, repo_url AS "repoUrl", 0 AS "openCount"`,
    [project.name, project.repoUrl],
  );
  return rows[0]!;
}

-- 002: read model for lists and the risk summary.

CREATE VIEW finding_overview AS
SELECT
  f.*,
  u.name AS assignee_name,
  (f.status IN ('new', 'triaged', 'in_progress') AND f.due_at < now()) AS overdue
FROM findings f
LEFT JOIN users u ON u.id = f.assignee_id;

# Contabo single-host staging/production configuration

Reviewable configuration only. No credentials, private hostnames or keys are
stored here.

- `mysql/99-repobeagle.cnf`: loopback bind, TLS required, TLS cert paths.
- `mysql/00-databases.sql`: separate `repobeagle_catalog` and
  `repobeagle_history` databases.
- `mysql/grants.sql.example`: loopback-only least-privilege accounts; API is
  SELECT-only on the public catalog and has no history privileges.
- `firewall/ufw.sh.example`: deny incoming, allow SSH/HTTP/HTTPS only.
- `nginx/repobeagle.conf`: HTTPS static frontend plus `/v1/` and
  `/openapi.json` proxy to loopback FastAPI.
- `systemd/`: API, single-worker amd64 scan override, encrypted backup,
  monitoring and public-site sync units/timers.

See `docs/contabo-deployment.md` and `docs/contabo-runbook.md` for the full
sequence, preservation gates, rollback and old-host pause/resume procedure.

# Keeping the fork current

The fork carries its own features on top of [Nginx Proxy Manager](https://github.com/NginxProxyManager/nginx-proxy-manager).
Upstream is MIT licensed: `LICENSE` stays unchanged, and upstream authorship is preserved because upstream commits are
merged, never copied or rebased.

## Branches

| Branch | Content | Rule |
| --- | --- | --- |
| `upstream-sync` | Exact copy of upstream's development branch | Fast-forward only, no fork commits |
| `main` | Default branch: the complete fork | Changes arrive through reviewed pull requests |
| `sync/upstream-<sha>` | One upstream merge | Created by `sync.sh`, deleted after it is merged |

Upstream's development branch is **`v2`**, its default branch. It no longer has a `develop` branch. The tracked branch
is set in `scripts/upstream/config`, and `sync.sh` warns if upstream changes its default branch (upstream also has a
`v3` branch). Changing the tracked branch is a reviewed decision.

No step runs automatically. Nothing is pushed, merged or published by the scripts.

## Routine

Check at least weekly, and immediately when upstream announces a release or security advisory. Watch the upstream
repository's releases and security advisories on GitHub to be notified.

```bash
scripts/upstream/sync.sh --check
```

The check lists new commits and flags likely security fixes by their messages. Messages can be vague: read every commit,
and treat changes under `backend/lib/access`, `backend/routes`, `backend/templates`, `backend/internal/token.js` and
`docker/rootfs/etc/nginx` as security relevant. A security fix gets its own sync without waiting for other work.

To bring the commits in:

```bash
scripts/upstream/sync.sh
```

```bash
scripts/upstream/verify.sh --integration
```

Then push the integration branch and open a pull request into `main`. The owner reviews and merges it with a merge
commit. Do not squash or rebase it: that would discard the upstream history and make every later merge conflict again.

Merging into `main` can start `.github/workflows/publish.yml` if publishing has been enabled for the repository.
Leave publishing disabled, or treat approval of the merge as approval to publish.

## Resolving conflicts

1. Look up the file in `scripts/upstream/inventory.tsv` to see why the fork changed it.
2. Start from upstream's new version and apply the fork's reason again. Do not keep an old copy of a file.
3. `frontend/src/locale`, `yarn.lock`: merge both sets of keys, then regenerate the lock file with `yarn install`.
4. Stage the files and run `scripts/upstream/sync.sh --record`, which updates the baseline and commits the merge.
5. If a conflict cannot be resolved safely, `git merge --abort`. Nothing outside the integration branch has changed.

## Keeping conflicts small

New behaviour goes into new files (`backend/lib/ha-*.js`, `backend/appsec/`, `docker/ha/`, separate prepare scripts and
services). An upstream file gets only the smallest hook that calls it, behind the HA switch so that standalone behaviour
is unchanged. Every such file needs a line in the inventory.

## Database migrations

- Upstream migrations (`backend/migrations/`) and fork migrations (`backend/ha-migrations/`) are separate and append
  only. Never edit or renumber either.
- Run the one-time migration job after a sync that adds migrations. Runtime instances cannot change the schema.
- Review each new upstream migration on PostgreSQL 15. New tables need a grant in `docker/ha/runtime.sql`
  (`verify.sh` checks this). New columns that hold secrets need an entry in `protectedFields` in
  `backend/lib/ha-crypto.js`.
- New files that upstream writes under `/data` must be captured in PostgreSQL (`backend/lib/ha-files.js`) or be
  disposable. `verify.sh` flags new paths.
- Old application versions must not run against a newer schema. The HA schema records the versions that may read it.
  Upstream migrations have no such guard, so plan an upgrade that includes them as: back up, stop all instances,
  migrate, start the new image.

## Regression testing

`verify.sh` runs the guards (licence, inventory, no new workflows, only in-memory volumes, the text the HA code relies
on, data paths, grants), the backend tests, lint and schema validation. `--integration` adds the Docker based suites in
`scripts/ci/`. Run the frontend tests when the frontend changed. Before a release, also start
`docker/ha/compose.yml` with the standalone override and check an attack request is refused and a benign one passes.

The guards are textual. They cannot prove that new upstream behaviour is stateless or safe: review is still required.

## Release

1. The sync pull request is merged and `verify.sh --integration` passes on `main`.
2. Take a database backup. Keep the state key separately.
3. With owner approval, build and push with `docker/ha/publish.sh --push` from `main`. It pushes `sha-<commit>` and `latest`.
4. Add the row to [RELEASES.md](RELEASES.md): fork commit, image digest, upstream version and commit (from
   `scripts/upstream/baseline`) and HA schema version.

## Rollback

- Before merging: close the pull request and delete the `sync/` branch.
- After merging, before deploying: revert the merge commit with `git revert -m 1 <merge>`. A later sync of the same
  commits then needs that revert reverted first.
- After deploying without schema changes: redeploy the previous image digest.
- After deploying with schema changes: stop every instance, restore the backup taken before the migration, then start
  the previous image. Configuration changes made since the backup are lost.

# Development and image delivery

Review upstream migrations, authentication, templates, dependencies and Certbot changes before importing them. Keep historical migrations and upstream attribution intact. Use focused local build, startup and feature checks. Manual regression suites remain available in the repository.

Pull requests and branch work do not run automated tests. Keep untrusted code off internal runners and never give it release secrets. Repository write access is restricted to organization owners. Default excludes public repositories. The owner enabled public access for selected repositories including this one on shared-ci. This group allows all workflows and is unsuitable for unrestricted publishing credentials.

## Publishing to Nexus

`.github/workflows/publish.yml` runs on every update of `main`, and can be started by hand. It needs no branch protection
or enablement switch: merging to `main` is releasing. It runs on the `bryce-shared-ci` runner, builds that commit, pushes
`sha-<commit>` and `latest`, pulls both back and reports the digest. A published `sha-<commit>` tag is never replaced.
Deploy by digest, never by `latest`.

It needs a Docker daemon on the runner, the variable `NEXUS_IMAGE` (registry and path, no scheme or tag) and the secrets
`NEXUS_USERNAME` and `NEXUS_PASSWORD`, at repository, organization or `npm-ha-nexus` environment level. Nexus must use
TLS and allow `latest` to be overwritten.

The repository is public and the runner pool is shared. Anyone who can run code on that runner, or write to `main`, can
reach the publishing credentials. Keep outside collaborators' workflow runs behind manual approval.

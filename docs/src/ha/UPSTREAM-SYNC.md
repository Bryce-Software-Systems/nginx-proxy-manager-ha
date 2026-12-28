# Development and image delivery

Review upstream migrations, authentication, templates, dependencies and Certbot changes before importing them. Keep historical migrations and upstream attribution intact. Use focused local build, startup and feature checks. Manual regression suites remain available in the repository.

Pull requests and branch work do not run automated tests. Keep untrusted code off internal runners and never give it release secrets. Repository write access is restricted to organization owners. Default excludes public repositories. The owner enabled public access for selected repositories including this one on shared-ci. This group allows all workflows and is unsuitable for unrestricted publishing credentials.

## Nexus after approved merges

The publish workflow is inactive by default. Protect `main` with required owner review and prohibit direct pushes. Restrict the `npm-ha-nexus` environment to approved deployments from that branch. Use a trusted isolated Docker release runner with GitHub CLI and jq. Give it a unique label specified by repository variable `NEXUS_RUNNER_LABEL`. Do not expose the host Docker socket to public PR jobs.

Set environment variable `NEXUS_IMAGE` to the registry and repository path without a scheme or tag. Set scoped environment secrets `NEXUS_USERNAME` and `NEXUS_PASSWORD`. Require TLS. In Nexus, forbid overwriting tags other than `latest`: `sha-<commit>` tags are immutable and `publish.sh` refuses to replace one. Only then set repository variable `NEXUS_PUBLISH_ENABLED=true`. The workflow checks the exact merged SHA, builds the frontend and image, logs in for publication only, pushes `sha-<commit>` and `latest`, pulls the result back to verify it and records the digest for rollback. If publishing was configured after a merge, start the workflow by hand on `main`. Deploy by digest, never by `latest`.

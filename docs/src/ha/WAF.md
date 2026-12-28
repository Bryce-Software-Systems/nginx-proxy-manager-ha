# Web application firewall

One image holds NPM, OpenResty, the open-appsec attachment and the open-appsec inspection agent (1.1.38). No companion
container, privileged mode, host IPC, added capability or persistent volume is needed. It is active in HA mode unless
`NPM_APPSEC=false`.

## Using it

- **Proxy host → Security tab:** enable the firewall, choose a policy and mode (prevent or detect), add exceptions (URL
  path, parameter name, client address), choose what happens when inspection is unavailable, and optionally set rate,
  connection and request size limits, IP allow and deny lists, response headers, backend TLS verification and client
  certificates. No restart or file editing.
- **Security page:** protected hosts, instance and agent health, revisions, events, custom policies, global defaults
  (including protecting new hosts automatically), event retention and the base open-appsec policy.

Both need an administrator. Changes are recorded in the audit log.

## Where state lives

| State | Where |
| --- | --- |
| Policies, exceptions, per-host settings, base policy | Encrypted configuration snapshot in PostgreSQL, same revision as the Nginx configuration |
| Learning data | Encrypted objects in `npm_ha.appsec_object`, through a loopback adapter for the upstream smartsync service |
| Security events | `npm_ha.security_event`, aggregated, pruned after the retention period |
| Compiled policy, caches, agent installation and identity, logs | tmpfs, rebuilt at every start. The vendor cloud issues a new anonymous identity each time |
| Threat intelligence | Basic model in the pinned agent image; updated by changing the digest |

## Vendor cloud dependency

The agent runs in open-appsec's `--hybrid_mode` and talks to `inext-agents.cloud.ngen.checkpoint.com` over HTTPS. No
account or token is used. The agent is not patched. The owner accepted this dependency.

| Situation | Observed |
| --- | --- |
| Cloud lost while running | Enforcement of the loaded policy continued (watched for over 5 minutes) |
| Enabling protection for a new host during an outage | Takes effect: the loaded default rule applies to it |
| Changing mode, confidence or exceptions during an outage | **Not applied.** Saved and shown as pending, retried until it applies |
| Cold start or container replacement during an outage | No policy loads. Protected hosts are refused and traffic health fails |
| Cloud returns | Automatic. A cold-started instance became healthy after about 5 minutes |

The agent reports that it must reach the service at least every 45 days. Outages of hours or days were not tested.
Consequences: keep at least one long-running instance during a vendor outage, and do not replace all instances at once
then. Hosts set to fail open are served without inspection while their instance cannot inspect.

### What is sent

Captured with a TLS interceptor during startup and test traffic. The only external destination seen was the host above.

- Registration and periodic patches: a generated token, container host name, agent version, platform, OS and kernel
  version, policy and health status.
- Events: agent service status, resource usage, traffic and attack counters under unnamed fields, asset counts and
  "first request for asset" notices **containing protected host names**.
- Not seen: request paths, query strings, cookies, authorisation headers, matched attack samples, backend addresses,
  database names or users, certificates, keys or policy contents.

This is one capture of one version, not a guarantee. NPM configuration, certificates, credentials and policies are
stored in PostgreSQL only; the cloud is never their source.

## Failure behaviour

The attachment module is built from source with `docker/openappsec/attachment-fail-closed.patch`: upstream accepts
requests while the module has no configuration or cannot register with the agent. The agent's fail-open setting is off,
and registrations are accepted only after a policy has loaded.

Fail open is per host. When the local enforcement probe fails twice, that instance recompiles those hosts without
inspection and switches it back when the probe passes. Requests in the few seconds before that are refused.

`/health/traffic` fails when a host that fails closed cannot be inspected, so a load balancer withdraws the instance.
It does not depend on PostgreSQL.

## Events and privacy

Only time, instance, host, action, incident type, severity, client address, method, path (long token-like segments
masked), matched location and parameter name, and a count are stored. The path is the only request content; the agent
is configured not to log query strings, headers or bodies with it. The agent's own log files in tmpfs contain matched
samples. Its upstream log forwarder, which copied them to the container log, is unregistered.

## Limitations

- A policy change takes from seconds to about two minutes to apply. There is no dry run: applying it is the validation.
- Exceptions match exactly. A URL exception for `/upload` does not cover `/upload/x`.
- Rate and connection limits are Nginx's, per instance. open-appsec rate limiting needs Redis and is rejected.
- Geographic restrictions and IP reputation feeds are not implemented.
- Redirection hosts, 404 hosts and streams are not inspected. The management interface is exempt.
- Learning components upload on a fixed 120-minute cycle, so the current window is lost with the container.
- The advanced ML model has its own licence, which has not been reviewed. It is not bundled.

## Components and licences

Agent, attachment and basic model: Apache-2.0, from the official images pinned by digest in `docker/Dockerfile`. The
official unified image (`agent-unified`) is Alpine with its own nginx and could not be the base of this Debian and
OpenResty image, so the agent's musl binaries run here with their libraries in a private directory. The upstream NPM
integration ([open-appsec-npm](https://github.com/openappsec/open-appsec-npm), MIT) uses a separate agent container and
a policy file.

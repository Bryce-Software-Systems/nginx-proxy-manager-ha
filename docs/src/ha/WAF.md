# Web application firewall

One image holds NPM, OpenResty, the open-appsec attachment and the open-appsec inspection agent (1.1.38). No companion
container, privileged mode, host IPC, added capability or persistent volume is needed. It is active in HA mode unless
`NPM_APPSEC=false`.

## Using it

- **Proxy host → Security tab:** inherit the global policy, choose a custom policy and mode (prevent or detect), or
  disable the firewall. Add exceptions (URL
  path, parameter name, client address), choose what happens when inspection is unavailable, and optionally set rate,
  connection and request size limits, IP allow and deny lists, response headers, backend TLS verification and client
  certificates. No restart or file editing.
- **Security page:** protected hosts, instance and agent health, revisions, events, custom policies, global defaults
  (the global policy and whether new hosts inherit it), event retention the base open-appsec policy and the
  [machine learning model](#machine-learning-model).

Both need an administrator. Changes are recorded in the audit log.

## Global policy

The global policy is chosen under the defaults on the Security page. A host is in one of three states:

| Configuration | Behaviour |
| --- | --- |
| Inherit | Uses the global policy. Choosing another one, or editing it, applies on every instance |
| Custom | Has its own policy or mode. Changing the global choice does not change its policy |
| Disabled | Not inspected |

New hosts inherit by default. Upgrading from a release without this switches that on once for an existing installation,
even if protecting new hosts was off; switch it off again on the Security page if you do not want it. Existing hosts do
not change until you choose them under **Apply global policy to existing hosts**, which lists them first. That replaces
custom policies and modes and turns protection on. Exceptions, the failure behaviour, rate limits and all other host
settings are kept. No database migration is needed.

## Where state lives

| State | Where |
| --- | --- |
| Policies, exceptions, per-host settings, base policy | Encrypted configuration snapshot in PostgreSQL, same revision as the Nginx configuration |
| Learning data | Encrypted objects in `npm_ha.appsec_object`, through a loopback adapter for the upstream smartsync service |
| Security events | `npm_ha.security_event`, aggregated, pruned after the retention period |
| Compiled policy, caches, agent installation and identity, logs | tmpfs, rebuilt at every start. The vendor cloud issues a new anonymous identity each time |
| Threat intelligence | Basic model in the pinned agent image; updated by changing the digest |
| Uploaded ML models, the selected one and each instance's state | `npm_ha.model*`. Model files are encrypted with the state key, separately from the configuration snapshot |

## Machine learning model

The image ships the basic model. An administrator can add open-appsec's advanced model on the Security page: download
`open-appsec-advanced-model.tgz` from [the vendor portal](https://my.openappsec.io/) with your own account (the model
has its own licence, which you accept there), upload it once, then activate it. NPM neither bundles nor downloads it and
needs no vendor account.

**Uploading** stores the file in PostgreSQL and changes nothing else. A newer upload replaces one that was never
activated. **Activating** switches one instance at a time, and only while the other running instances inspect correctly.
Each one:

1. downloads the model into memory-backed storage and checks it against the checksums recorded at upload;
2. refuses it if the container has too little free memory;
3. restarts only the open-appsec inspection processes. Nginx and the container keep running;
4. confirms that the new processes read that file, then that a test attack is blocked and a harmless request passes.

That instance refuses requests while its processes restart (about 3 to 5 seconds in testing; hosts set to fail open
are not switched to unprotected for it). If a check fails, or takes more than 30 seconds after the restart, the instance
returns to the previous model (about 40 seconds of refused requests in testing), and the cluster is rolled back to it.
The failure is shown on the page and in the audit log. **Revert to basic** is the same operation.

A new or recreated container restores the selected model from PostgreSQL before its agent starts, and waits for the
database to do so. Running instances keep their loaded model while the database is unreachable; management returns 503.
A change interrupted by an outage continues afterwards.

Until you first activate or revert, nothing changes: a file mounted at
`/advanced-model/open-appsec-advanced-model.tgz`, if you use one, stays in force. Afterwards the choice made in NPM
applies and the mount is ignored.

### Checks on an upload

The vendor publishes no signature or checksum for the model, so **authenticity cannot be verified**. The SHA-256 shown
only detects changes after your upload. Only upload a file you downloaded from the portal yourself.

Accepted: a gzipped tar of at most 32 MiB (128 MiB unpacked) holding regular files only: `waap.data` (required),
`1.data`, `2.data`, `8.data`, and licence or readme documents, which are not installed. Links, directories, other names,
duplicate entries and damaged archives are rejected, and nothing in an archive is executed. These limits and names
were chosen without a genuine advanced model to compare with. If yours is rejected, the message names the reason.

### Memory

Every inspection process (one per CPU) reads the whole model and needs about 7 times the size of `waap.data` to do so.
With 4 processes, a 40 MB model peaked near 1.5 GiB: it loaded in a 2 GiB container and was refused by the check above
in a 1 GiB one. The basic model (under 1 MB) used about 330 MiB, peaking near 480 MiB.

### What was not tested

No genuine advanced model was available. Testing used the basic model's data, relabelled and padded, on three containers
on one machine. So it is **unverified** that the vendor's archive passes the checks above, loads this way, fits in your
memory limit or detects more. Activate it on a staging deployment first, and check the version each instance reports.

## Vendor cloud dependency

The agent runs in open-appsec's `--hybrid_mode` and talks to `inext-agents.cloud.ngen.checkpoint.com` over HTTPS. No
account or token is used. The agent is not patched. The owner accepted this dependency.

| Situation | Observed |
| --- | --- |
| Cloud lost while running | Enforcement of the loaded policy continued (watched for over 5 minutes) |
| Enabling protection for a new host during an outage | Takes effect: the loaded default rule applies to it |
| Changing mode, confidence or exceptions during an outage | **Not applied.** Saved and shown as pending. The previous settings stay enforced |
| Cold start or container replacement during an outage | No policy loads. Protected hosts are refused and traffic health fails |
| Cloud returns | Automatic. A cold-started instance became healthy, and a queued change applied, after about 4 to 10 minutes |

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

## Wanted and applied settings

Saving a setting does not put it in force; each instance's agent has to apply it. Each replica reports which host
settings its agent has actually applied. The Security tab and page show, per host, how many instances apply what is
saved and name those that do not, which keep enforcing their previous settings. An instance that stopped reporting counts
as not applied until it is forgotten after a day. `/health/policy` on port 8089 is 503 while an instance is behind. It is
not part of `/health/traffic`: withdrawing every instance because a change is pending during a vendor outage would take
all sites down. Saving a **stricter** setting therefore leaves the old one in force until applied; check the status
before relying on it.

## Failure behaviour

The attachment module is built from source with `docker/openappsec/attachment-fail-closed.patch`: upstream accepts
requests while the module has no configuration or cannot register with the agent. The agent's fail-open setting is off,
and registrations are accepted only after a policy has loaded.

**Agent crash, tested in one container.** A protected host was probed continuously with benign requests and SQL
injection attempts, each marked so the backend log showed what arrived. No attack reached the backend in either case.

- Inspection processes killed with SIGSEGV: the watchdog restarted them. Requests were refused for about 5 seconds and
  readiness was 503 for about 7.
- All agent processes killed with their supervision paused, including an Nginx reload during the outage: every request
  was refused for 84 seconds and `/health/traffic` and `/health/waf` stayed 503. After supervision resumed, the agent
  recovered in about 5 seconds, with one further 2-second readiness blip.

- Every agent process killed with SIGSEGV five times while 8 parallel clients sent requests: of 20,644 requests sent
  after the kill returned, none reached the backend. No injection attempt reached it in any cycle.

- The whole agent service restarted, which also happens when its sidecar or smartsync process dies: requests were
  refused while it was down, and it recovered in about 35 seconds. Before the agent's install directory was cleared at
  each start, such a restart left every protected host refused until the container was replaced.

A hung but running agent, and a crash while a large request body is still uploading, were not tested.

A refused request has its connection closed without an HTTP response. The container's own health check only watches
Nginx, so withdraw instances with `/health/traffic`.

Fail open is per host. When the local enforcement probe fails twice, that instance recompiles those hosts without
inspection and switches it back when the probe passes. Requests in the few seconds before that are refused.

`/health/traffic` fails when a host that fails closed cannot be inspected, so a load balancer withdraws the instance.
It does not depend on PostgreSQL.

## Events and privacy

Only time, instance, host, action, incident type, severity, client address, method, path (long token-like segments
masked), matched location and parameter name, and a count are stored. The path is the only request content; the agent
is configured not to log query strings, headers or bodies with it. The agent's own log files in tmpfs contain matched
samples. Its upstream log forwarder, which copied them to the container log, is unregistered.

## Client addresses

No forwarding header is trusted unless `NPM_TRUSTED_PROXIES` names the proxy that sends it
([deployment](../../../docker/ha/README.md)). Load balancers that pass TCP through can send it with
[PROXY protocol](../../../docker/ha/README.md#proxy-protocol) on separate listeners instead. Rate limits, address lists, access lists, WAF exceptions and events use
that address.

## Limitations

- A policy change takes from seconds to several minutes to apply. There is no dry run: applying it is the validation.
- Exceptions match exactly. A URL exception for `/upload` does not cover `/upload/x`.
- Rate and connection limits are Nginx's, per instance. open-appsec rate limiting needs Redis and is rejected.
- Geographic restrictions and IP reputation feeds are not implemented.
- Redirection hosts, 404 hosts and streams are not inspected. The management interface is exempt.
- Learning data is uploaded on open-appsec's own schedule. What it has not uploaded yet is lost with the container.
  Uploaded data was read back by a replacement container; its effect on later decisions was not measured.
- The advanced ML model is not bundled. See [Machine learning model](#machine-learning-model).

## Sizing

One instance limited to 2 CPUs and 2 GiB, inspecting about 850 requests per second for 25 minutes, used up to 360 MiB
and saturated both CPUs, with a stable process count and no restart. Idle it used about 230 MiB. That is one synthetic
run on a shared VM: measure your own traffic. Logs sit on tmpfs and rotate by size every five minutes.

## Components and licences

Agent, attachment and basic model: Apache-2.0, from the official images pinned by digest in `docker/Dockerfile`. The
official unified image (`agent-unified`) is Alpine with its own nginx and could not be the base of this Debian and
OpenResty image, so the agent's musl binaries run here with their libraries in a private directory. The upstream NPM
integration ([open-appsec-npm](https://github.com/openappsec/open-appsec-npm), MIT) uses a separate agent container and
a policy file.

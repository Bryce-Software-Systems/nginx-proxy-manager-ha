import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { appendFileSync, mkdirSync, mkdtempSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { load } from "js-yaml";
import { createBuffer, parseEvent, parseFailure } from "../appsec/events.js";
import { canaryHost, defaultPolicy, PolicyError, parsePolicy, policyHeader, policyRevision } from "../appsec/policy.js";
import {
	defaultHost,
	defaultSecurity,
	effectiveHost,
	hostConfiguration,
	hostFingerprint,
	importedSecurity,
	inheritGlobalPolicy,
	nginxHost,
	protectedHost,
	renderSecurityPolicy,
	SecurityError,
	upgradeSecurity,
	validateGlobal,
	validateHost,
} from "../appsec/security.js";
import { createStore, objectKey } from "../appsec/store.js";
import { createTail } from "../appsec/tail.js";
import { deployment } from "../lib/ha-appsec.js";
import { convertRow } from "../lib/ha-convert.js";
import { unlock } from "../lib/ha-crypto.js";
import { createProbes } from "../lib/ha-health.js";
import { bypassesInspection, instanceConf } from "../lib/ha-nginx.js";
import { applySecurity } from "../lib/ha-security.js";
import { createReporter } from "../lib/ha-status.js";

const secured = () => {
	const security = defaultSecurity();
	security.hosts[1] = validateHost(
		{
			waf: {
				enabled: true,
				mode: "detect",
				exceptions: [
					{ type: "url", value: "/upload" },
					{ type: "source_ip", value: "198.51.100.7" },
				],
			},
			rate_limit: { requests_per_second: 5, burst: 10 },
			ip_deny: ["203.0.113.0/24"],
		},
		security,
	);
	return security;
};

test("policy has a rule per protected domain and an enforcing canary", () => {
	const doc = load(
		renderSecurityPolicy(secured(), [
			{ id: 1, domains: ["a.test", "b.test"] },
			{ id: 2, domains: ["c.test"] },
		]),
	);
	const rules = doc.policies["specific-rules"];
	assert.deepEqual(
		rules.map((rule) => rule.host),
		["a.test", "b.test", canaryHost],
	);
	assert.equal(rules[0].mode, "detect-learn");
	assert.deepEqual(rules[0].exceptions, ["npm-exception-1-0", "npm-exception-1-1"]);
	assert.deepEqual(doc.exceptions[1].sourceIp, ["198.51.100.7"]);
	assert.deepEqual(doc.exceptions[0], { name: "npm-exception-1-0", action: "accept", url: ["/upload"] });
	assert.equal(rules.at(-1).mode, "prevent");
	assert.equal(policyRevision(policyHeader(7) + "policies: {}"), "7");
});

test("rejects unusable base policies and settings", () => {
	for (const text of [
		"",
		"policies: [",
		"policies: {}",
		`apiVersion: v1beta2\n${defaultPolicy}`,
		defaultPolicy.replace("- webapp-default-practice", "- missing-practice"),
		defaultPolicy.replace("name: webapp-default-practice", "name: npm-mine"),
		defaultPolicy.replace("    web-attacks:", "    rate-limit:\n      rules:\n        - uri: /\n    web-attacks:"),
	])
		assert.throws(() => parsePolicy(text), PolicyError);
	const security = defaultSecurity();
	for (const host of [
		{ unknown: 1 },
		{ waf: { enabled: "yes" } },
		{ waf: { policy: "nope" } },
		{ waf: { exceptions: [{ type: "url", value: "no-slash" }] } },
		{ ip_deny: ["10.0.0.0/8; include /etc/passwd"] },
		{ headers: { frame_options: 'DENY"; evil' } },
		{ client_ca: "not a certificate" },
		{ rate_limit: { requests_per_second: -1 } },
	])
		assert.throws(() => validateHost(host, security), SecurityError, JSON.stringify(host));
	assert.throws(
		() => validateGlobal({ defaults: { policy: "missing" }, policies: {}, base: defaultPolicy }),
		SecurityError,
	);
});

test("generates directives and switches inspection per host", (t) => {
	const dir = mkdtempSync(join(tmpdir(), "npm-sec-"));
	t.after(() => rmSync(dir, { recursive: true, force: true }));
	mkdirSync(join(dir, "compiled", "proxy_host"), { recursive: true });
	const file = join(dir, "compiled", "proxy_host", "1.conf");
	const conf = "server {\n  server_name a.test b.test;\n}\n";
	writeFileSync(file, conf);
	let summary = applySecurity(dir, secured(), { appsec: true });
	assert.deepEqual(summary, { protected: 1, fail_open: [], fail_closed: 1 });
	assert.match(readFileSync(file, "utf8"), /cp-nano-nginx-attachment on;\n\s+limit_req zone=npm_sec_1_req burst=10/);
	assert.match(readFileSync(join(dir, "compiled", "security.http"), "utf8"), /geo \$npm_sec_1_deny/);
	writeFileSync(file, conf);
	summary = applySecurity(dir, secured(), { appsec: true, bypass: new Set([1]) });
	assert.ok(!readFileSync(file, "utf8").includes("cp-nano"));
	assert.deepEqual(nginxHost(defaultSecurity(), 2, { appsec: true, inspect: true }), { http: [], server: [] });
	assert.equal(defaultHost().waf.enabled, false);
	// A partial stored record must not break rendering
	const partial = defaultSecurity();
	partial.hosts[1] = { waf: { enabled: true } };
	assert.deepEqual(nginxHost(partial, 1, { appsec: true, inspect: true }).server, ["cp-nano-nginx-attachment on;"]);
});

test("instance configuration keeps inspection off except where enabled", () => {
	const base = "events {\n}\nhttp {\n\tset_real_ip_from 10.0.0.0/8; # local\n\treal_ip_header X-Real-IP;\n}\n";
	const plain = instanceConf(base, false);
	assert.ok(!plain.includes("cp-nano") && plain.includes("127.0.0.2:8091"));
	const waf = instanceConf(base, true, undefined, "/x/security.http");
	assert.ok(waf.includes("cp-nano-nginx-attachment off;") && waf.includes("include /x/security.http;"));
	assert.ok(waf.includes(`server_name ${canaryHost};`) && waf.includes("127.0.0.3:80"));
	assert.ok(!plain.includes("set_real_ip_from") && plain.includes("more_clear_input_headers X-Forwarded-For"));
	const proxied = instanceConf(base, false, { header: "CF-Connecting-IP", proxies: "172.20.0.0/16, cdn" });
	assert.ok(proxied.includes("set_real_ip_from 172.20.0.0/16;") && !proxied.includes("10.0.0.0/8"));
	assert.ok(proxied.includes("real_ip_header CF-Connecting-IP;") && !proxied.includes("more_clear_input_headers"));
	for (const client of [
		{ header: "CF-Connecting-IP" },
		{ header: "a; include /x", proxies: "cdn" },
		{ proxies: "0.0.0.0/0; include /x" },
	])
		assert.throws(() => instanceConf(base, false, client));
	assert.throws(() => instanceConf("events {}", true));
	assert.ok(bypassesInspection('"cp-nano-nginx-attachment" off;'));
	assert.ok(!bypassesInspection("proxy_set_header Host $host;"));
});

test("events are reduced, redacted and aggregated", () => {
	const line = `x {"eventTime": "2026-01-02T03:04:05.000","eventName": "Web Request","eventSeverity": "Critical","eventAudience": "Security","eventData": {"securityAction": "Prevent","httpHostName": "a.test","httpUriPath": "/reset/abcdefghijklmnopqrstuvwxyz0123456789?token=secret","waapIncidentType": "SQL Injection","matchedSample": "password=hunter2","matchedLocation": "url parameter","matchedParameter": "id","sourceIP": "203.0.113.9","httpMethod": "GET","httpRequestHeaders": "Cookie: s=1"}}`;
	const event = parseEvent(line);
	assert.equal(event.path, "/reset/[redacted]");
	assert.equal(event.matched, "url parameter: id");
	assert.ok(!/hunter2|secret|Cookie/.test(JSON.stringify(event)));
	assert.equal(parseEvent("not json"), null);
	const buffer = createBuffer(1);
	buffer.add(event);
	buffer.add(event);
	buffer.add({ ...event, host: "other" });
	const batch = buffer.take();
	assert.equal(batch.rows[0].count, 2);
	assert.equal(batch.dropped, 1);
});

test("log tail follows appends and rotation", (t) => {
	const dir = mkdtempSync(join(tmpdir(), "npm-tail-"));
	t.after(() => rmSync(dir, { recursive: true, force: true }));
	const lines = [];
	const read = createTail(dir, /^a\.log/, (line) => lines.push(line));
	writeFileSync(join(dir, "a.log"), "one\ntw");
	read();
	appendFileSync(join(dir, "a.log"), "o\n");
	read();
	renameSync(join(dir, "a.log"), join(dir, "a.log.1"));
	writeFileSync(join(dir, "a.log"), "three\n");
	read();
	assert.deepEqual(lines.sort(), ["one", "three", "two"]);
});

test("traffic health ignores the database and fails when required inspection does", async () => {
	let blocked = 403;
	const get = async (options) => (options.port === 80 && options.path.includes("UNION") ? blocked : 200);
	let status = null;
	const probes = createProbes({ appsec: true, status: () => status, get });
	assert.equal((await probes.traffic()).code, 200);
	assert.equal((await probes.database()).code, 503);
	blocked = 200; // inspection bypassed
	assert.deepEqual((await probes.traffic()).body.checks, { nginx: true, waf: false });
	status = { wafRequired: false, time: 0 };
	assert.equal((await probes.traffic()).code, 200);
});

test("learning storage encrypts objects and speaks the shared storage API", async (t) => {
	process.env.NPM_HA_KEY = randomBytes(32).toString("hex");
	unlock("test-cluster");
	const rows = new Map();
	const query = async (sql, [key, data]) => {
		if (sql.startsWith("INSERT")) rows.set(key, data);
		else if (sql.startsWith("SELECT data")) return { rows: rows.has(key) ? [{ data: rows.get(key) }] : [] };
		else
			return {
				rows: [...rows.keys()].filter((k) => k.startsWith(key)).map((k) => ({ key: k, modified: new Date(0) })),
			};
		return { rows: [] };
	};
	const server = createStore({ query }).listen(0, "127.0.0.1");
	t.after(() => server.close());
	await new Promise((resolve) => server.once("listening", resolve));
	const url = `http://127.0.0.1:${server.address().port}/api/`;
	const body = randomBytes(64);
	assert.equal((await fetch(`${url}t1/a.data`, { method: "PUT", body })).status, 200);
	assert.ok(!rows.get("t1/a.data").includes(body.toString("base64")));
	assert.deepEqual(Buffer.from(await (await fetch(`${url}t1//a.data`)).arrayBuffer()), body);
	assert.match(await (await fetch(`${url}?list-type=2&prefix=t1/`)).text(), /<Key>t1\/a\.data<\/Key>/);
	assert.equal((await fetch(`${url}t1/missing`)).status, 404);
	rows.set("t1/b.data", rows.get("t1/a.data"));
	assert.equal((await fetch(`${url}t1/b.data`)).status, 503, "ciphertext is bound to its key");
	assert.equal(objectKey("//x///y"), "x/y");
});

test("a host is only reported active where a replica has applied its settings", () => {
	const security = secured();
	const wanted = hostFingerprint(security, 1, ["b.test", "a.test"]);
	assert.equal(wanted, hostFingerprint(security, 1, ["a.test", "b.test"]));
	security.hosts[1].waf.exceptions = [];
	assert.notEqual(hostFingerprint(security, 1, ["a.test", "b.test"]), wanted);
	const node = (name, kind, extra) => ({ name, kind, revision: "5", healthy: true, seconds_since_seen: 3, ...extra });
	const nodes = [
		node("a", "npm"),
		node("a", "appsec", { hosts: { 1: "new" } }),
		node("b", "npm"),
		node("b", "appsec", { hosts: { 1: "old" } }),
		node("c", "npm", { seconds_since_seen: 600 }),
		node("d", "npm", { revision: "4" }),
		node("d", "appsec", { hosts: { 1: "new" } }),
	];
	const state = deployment(nodes, { id: 1, revision: 5n, fingerprint: "new" });
	assert.deepEqual(state, { replicas: 4, active: 1, pending: ["b", "c", "d"] });
	assert.deepEqual(deployment(nodes, { id: 1, revision: 5n, fingerprint: null }).pending, ["c", "d"]);
});

test("importing an old policy keeps every host protected", () => {
	const base = `policies:
  default:
    mode: prevent-learn
  specific-rules:
    - host: watch.test
      mode: detect-learn
    - host: off.test
      mode: inactive
`;
	const host = (id, name) => ({ id, domain_names: JSON.stringify([name]) });
	const security = importedSecurity(base, [host(1, "other.test"), host(2, "watch.test"), host(3, "off.test")]);
	assert.equal(security.hosts[1].waf.enabled, true);
	assert.equal(security.hosts[1].waf.mode, "policy");
	assert.equal(security.hosts[2].waf.mode, "detect");
	assert.equal(security.hosts[3], undefined);
	assert.equal(security.defaults.protect_new_hosts, true);
});

test("SQLite rows lose unknown columns and keep their dates", () => {
	const columns = { id: { type: "integer" }, created_on: { type: "timestamp without time zone" } };
	const row = convertRow({ id: 4, created_on: 0, use_openappsec: 1 }, columns);
	assert.deepEqual(row, { id: 4, created_on: new Date(0) });
});

test("policy is not reported current while inspection is down", async () => {
	const file = join(mkdtempSync(join(tmpdir(), "npm-status-")), "status.json");
	const report = createReporter({
		db: () => {
			throw new Error("no database");
		},
		file,
	});
	const state = { appsec: true, summary: { fail_closed: 1 }, wanted: {} };
	for (const inspecting of [true, false]) {
		await report(1n, "", { ...state, inspecting });
		assert.equal(JSON.parse(readFileSync(file, "utf8")).policyCurrent, inspecting);
	}
});

test("inheriting hosts follow the global policy, and applying it keeps everything else", () => {
	const security = secured();
	assert.equal(hostConfiguration(effectiveHost(security, 1)), "custom");
	assert.equal(hostConfiguration(effectiveHost(security, 2)), "disabled");
	const before = structuredClone(security.hosts[1]);
	const fingerprint = hostFingerprint(security, 1, ["a.test"]);

	inheritGlobalPolicy(security, [1, 2]);
	assert.equal(hostConfiguration(effectiveHost(security, 1)), "inherit");
	assert.equal(hostConfiguration(effectiveHost(security, 2)), "inherit");
	assert.deepEqual(security.hosts[1], { ...before, waf: { ...before.waf, policy: null, mode: "policy" } });
	assert.notEqual(hostFingerprint(security, 1, ["a.test"]), fingerprint);

	security.hosts[3] = validateHost({ waf: { enabled: true, policy: "strict" } }, security);
	security.defaults.mode = "detect";
	assert.equal(effectiveHost(security, 1).effective.mode, "detect");
	assert.equal(effectiveHost(security, 2).effective.mode, "detect");
	assert.equal(effectiveHost(security, 3).effective.policy, "strict");
	assert.equal(hostConfiguration(effectiveHost(security, 3)), "custom");
});

test("inheritance is switched on once for stored settings and can then be switched off", () => {
	const old = { ...secured(), version: 1 };
	old.defaults.protect_new_hosts = false;
	const upgraded = upgradeSecurity(old);
	assert.equal(upgraded.defaults.protect_new_hosts, true);
	assert.deepEqual(upgraded.hosts, old.hosts);
	upgraded.defaults.protect_new_hosts = false;
	assert.equal(upgradeSecurity(upgraded).defaults.protect_new_hosts, false);
});

test("upgrading keeps every host's mode and failure behaviour", () => {
	const security = secured();
	security.version = 2;
	security.defaults = { protect_new_hosts: true, policy: "monitor", retention_days: 30 };
	const stored = (waf) => ({
		...defaultHost(),
		waf: { ...defaultHost().waf, enabled: true, fail_open: false, ...waf },
	});
	security.hosts = {
		1: stored({}),
		2: stored({ fail_open: true }),
		3: stored({ mode: "prevent" }),
		4: stored({ policy: "strict" }),
	};
	const before = [1, 2, 3, 4].map((id) => effectiveHost({ ...security, defaults: { ...security.defaults } }, id));
	const upgraded = upgradeSecurity(security);
	assert.equal(upgraded.defaults.mode, "detect");
	assert.equal(upgraded.defaults.fail_open, false);
	assert.deepEqual(
		[1, 2, 3, 4].map((id) => effectiveHost(upgraded, id).effective.mode),
		["detect", "detect", "prevent", "prevent"],
	);
	assert.deepEqual(
		[1, 2, 3, 4].map((id) => effectiveHost(upgraded, id).effective.fail_open),
		before.map((host) => host.waf.fail_open),
	);
	// Only the inheriting host that had the default now follows the global failure behaviour
	assert.deepEqual(
		[1, 2, 3, 4].map((id) => upgraded.hosts[id].waf.fail_open),
		[null, true, false, false],
	);
});

test("global failure behaviour reaches inheriting hosts and leaves overrides alone", () => {
	const security = defaultSecurity();
	security.hosts = { 1: protectedHost(), 2: protectedHost() };
	security.hosts[2].waf.fail_open = false;
	const directives = (id) => nginxHost(security, id, { appsec: true, inspect: true }).server;
	assert.ok(!directives(1).includes("cp-nano-fail-open on;"));
	security.defaults.fail_open = true;
	assert.ok(directives(1).includes("cp-nano-fail-open on;"));
	assert.ok(!directives(2).includes("cp-nano-fail-open on;"));
	security.defaults.mode = "detect";
	assert.equal(effectiveHost(security, 1).effective.mode, "detect");
});

test("a request that could not be inspected is recorded apart from attacks", () => {
	const line =
		'2026/12/30 16:18:23 [warn] 939#939: *396 npm-inspection-failure reason=timeout action=blocked phase=req_header_handler elapsed_ms=1000 timeout_ms=1000, client: 10.0.0.9, server: registry.test, request: "PUT /v2/a/blobs/uploads/0123456789abcdef0123456789abcdef?_state=secret HTTP/1.1", host: "registry.test"';
	const event = parseFailure(line);
	assert.equal(event.action, "InspectionBlocked");
	assert.equal(event.incident, "timeout: req_header_handler");
	assert.equal(event.matched, "1000 of 1000 ms");
	assert.equal(event.host, "registry.test");
	assert.equal(event.path, "/v2/a/blobs/uploads/[redacted]");
	// Text from the client cannot forge a record
	assert.equal(parseFailure(`2026/12/30 16:18:23 [warn] 1#1: *1 upstream timed out, request: "GET /${line}"`), null);
});

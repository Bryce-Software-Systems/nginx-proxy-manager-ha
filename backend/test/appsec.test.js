import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { test } from "node:test";
import { load } from "js-yaml";
import { canaryHost, defaultPolicy, PolicyError, parsePolicy, renderPolicy } from "../appsec/policy.js";
import { createStore, objectKey } from "../appsec/store.js";
import { unlock } from "../lib/ha-crypto.js";
import { createProbes } from "../lib/ha-health.js";
import { bypassesInspection, instanceConf } from "../lib/ha-nginx.js";

test("every rendered policy carries an enforcing canary rule", () => {
	const doc = load(renderPolicy(defaultPolicy.replaceAll("prevent-learn", "detect-learn")));
	const rule = doc.policies["specific-rules"].at(-1);
	assert.equal(rule.host, canaryHost);
	assert.equal(rule.mode, "prevent");
	assert.ok(doc.practices.some((item) => item.name === canaryHost));
	assert.ok(doc["custom-responses"].some((item) => item.name === canaryHost));
});

test("rejects unusable policies", () => {
	for (const text of [
		"",
		"policies: [",
		"policies: {}",
		defaultPolicy.replace("- webapp-default-practice", "- missing-practice"),
		defaultPolicy.replace("mode: prevent-learn", "mode: sometimes"),
		defaultPolicy.replace("name: webapp-default-practice", `name: ${canaryHost}`),
		defaultPolicy.replace("specific-rules: []", `specific-rules:\n    - host: ${canaryHost}`),
		defaultPolicy.replace("    web-attacks:", "    rate-limit:\n      rules:\n        - uri: /\n    web-attacks:"),
	])
		assert.throws(() => parsePolicy(text), PolicyError);
});

test("instance configuration adds the canary only with WAF and always serves a health endpoint", () => {
	const base = "events {\n}\nhttp {\n\tsendfile on;\n}\n";
	const plain = instanceConf(base, false);
	assert.ok(!plain.includes(canaryHost));
	assert.ok(plain.includes("127.0.0.2:8091"));
	const waf = instanceConf(base, true);
	assert.ok(waf.includes(`server_name ${canaryHost};`));
	assert.throws(() => instanceConf("events {}", true));
	const conf = "http {\n\treal_ip_header X-Real-IP;\n}\n";
	assert.ok(instanceConf(conf, false, "CF-Connecting-IP").includes("real_ip_header CF-Connecting-IP;"));
	assert.throws(() => instanceConf(conf, false, "a; include /x"));
});

test("detects directives that would skip inspection", () => {
	assert.ok(bypassesInspection('"cp-nano-nginx-attachment" off;'));
	assert.ok(bypassesInspection("ngx_cp_async_mode on;"));
	assert.ok(!bypassesInspection("proxy_set_header Host $host;"));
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
	assert.equal((await fetch(`${url}t1/a.data`, { method: "DELETE" })).status, 405);
	rows.set("t1/b.data", rows.get("t1/a.data"));
	assert.equal((await fetch(`${url}t1/b.data`)).status, 503, "ciphertext is bound to its key");
	assert.equal(objectKey("//x///y"), "x/y");
});

test("traffic health ignores the database and fails when inspection does", async () => {
	let blocked = 403;
	const get = async (options) => (options.port === 80 && options.path.includes("UNION") ? blocked : 200);
	const probes = createProbes({ appsec: true, status: () => null, get });
	assert.equal((await probes.traffic()).code, 200);
	assert.equal((await probes.database()).code, 503);
	assert.equal((await probes.replication()).code, 503);
	blocked = 200; // inspection bypassed
	assert.deepEqual((await probes.traffic()).body.checks, { nginx: true, waf: false });
	assert.equal((await createProbes({ appsec: false, status: () => null, get }).traffic()).code, 200);
});

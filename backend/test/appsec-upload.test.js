// Regression tests for legitimate uploads being refused by inspection, in detect and in prevent mode.
import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import { request } from "node:http";
import test from "node:test";
import { setTimeout as delay } from "node:timers/promises";

// The engine's own limits (3 seconds of inspection, 1 minute for a request to arrive) refused docker push and slow
// clients with 403 in either mode. The image has to keep raising them.
test("the agent is given bounded time to inspect large and slow uploads", () => {
	const script = readFileSync(new URL("../../docker/openappsec/start-agent.sh", import.meta.url), "utf8");
	const { agentSettings } = JSON.parse(/<<'JSON'\n([\s\S]+?)\nJSON\n/.exec(script)[1]);
	const value = (name) => Number(agentSettings.find((item) => item.key === `agent.${name}.nginxModule`)?.value);
	const within = (name, low, high) => assert.ok(value(name) >= low && value(name) <= high, name);
	within("reqProccessingTimeout", 300000, 600000);
	within("transactionEntryTimeoutMinutes", 30, 60);
	for (const phase of ["reqHeader", "reqBody", "resHeader", "resBody", "wait"])
		within(`${phase}ThreadTimeout`, 1000, 1000);
	// The agent's acknowledgement is waited for 50 ms per retry
	within("minRetriesForVerdict", 20, 20);
});

// Against a running HA instance with a Docker registry (registry:2) behind an inspected proxy host:
//   NPM_UPLOAD_URL=http://proxy.address NPM_UPLOAD_HOST=registry.example
// Run it once with the host in detect mode and once in prevent mode. NPM_UPLOAD_MB sets the large blob's size.
const { NPM_UPLOAD_URL: url, NPM_UPLOAD_HOST: host, NPM_UPLOAD_MB: megabytes = "200" } = process.env;

const send = (method, path, { body, pace } = {}) =>
	new Promise((resolve, reject) => {
		const req = request(new URL(path, url), {
			method,
			headers: {
				host: host || new URL(url).host,
				...(body ? { "content-type": "application/octet-stream", "content-length": body.length } : {}),
			},
		});
		req.on("error", reject);
		req.on("response", (res) => {
			res.resume();
			res.on("end", () => resolve(res));
		});
		(async () => {
			const step = pace?.bytes ?? body?.length ?? 1;
			for (let offset = 0; body && offset < body.length && !req.destroyed; offset += step) {
				req.write(body.subarray(offset, offset + step));
				if (pace) await delay(pace.every);
			}
			req.end();
		})().catch(reject);
	});

async function uploadBlob(body, pace) {
	const started = await send("POST", "/v2/npm-upload-test/blobs/uploads/");
	assert.equal(started.statusCode, 202);
	const location = new URL(started.headers.location, url);
	location.searchParams.set("digest", `sha256:${createHash("sha256").update(body).digest("hex")}`);
	const done = await send("PUT", `${location.pathname}${location.search}`, { body, pace });
	assert.equal(done.statusCode, 201);
}

const skip = url ? false : "NPM_UPLOAD_URL is not set";

test("a large binary layer is accepted", { skip }, () => uploadBlob(randomBytes(Number(megabytes) * 1024 * 1024)));

test("an upload that takes longer than a minute is accepted", { skip }, () =>
	uploadBlob(randomBytes(8 * 1024 * 1024), { bytes: 100 * 1024, every: 1000 }),
);

// Health of one instance, for load balancers, tunnel connectors and operators. Uses no database credentials: the
// replication state comes from the file the backend keeps in tmpfs.
import { readFileSync } from "node:fs";
import { createServer, request } from "node:http";
import { connect } from "node:net";
import { canaryHost } from "../appsec/policy.js";

// A SQL injection probe that every supported policy must refuse
const attack = "/?id=1%27%20UNION%20SELECT%20username%2Cpassword%20FROM%20users%20WHERE%20%271%27%3D%271";
const staleAfter = 15000;

export function httpStatus(options) {
	return new Promise((resolve) => {
		const req = request({ timeout: 2000, agent: false, ...options }, (res) => {
			res.resume();
			resolve(res.statusCode);
		});
		req.on("timeout", () => req.destroy());
		req.on("error", () => resolve(0));
		req.end();
	});
}

const reachable = ({ host, port }) =>
	new Promise((resolve) => {
		const socket = connect({ host, port: Number(port), timeout: 2000 });
		const done = (result) => {
			socket.destroy();
			resolve(result);
		};
		socket.on("connect", () => done(true));
		socket.on("timeout", () => done(false));
		socket.on("error", () => done(false));
	});

export function createProbes({ appsec, status, get = httpStatus, tcp = reachable, apiPort = 3000 }) {
	const nginx = async () => (await get({ host: "127.0.0.2", port: 8091, path: "/" })) === 200;
	const waf = async () => {
		const probe = (path) => get({ host: "127.0.0.2", port: 80, path, headers: { host: canaryHost } });
		const [benign, hostile] = await Promise.all([probe("/"), probe(attack)]);
		return benign === 200 && hostile === 403;
	};
	const fresh = () => {
		const value = status();
		return value && Date.now() - value.time < staleAfter ? value : null;
	};
	const result = (ok, extra) => ({ code: ok ? 200 : 503, body: { status: ok ? "ok" : "failed", ...extra } });
	return {
		// Whether this instance should receive traffic. Deliberately independent of the database.
		traffic: async () => {
			const checks = { nginx: await nginx() };
			// Required unless the backend has reported that no host needs it
			if (appsec && status()?.wafRequired !== false) checks.waf = await waf();
			return result(Object.values(checks).every(Boolean), { checks });
		},
		nginx: async () => result(await nginx()),
		waf: async () => (appsec ? result(await waf()) : { code: 404, body: { status: "disabled" } }),
		api: async () => result((await get({ host: "127.0.0.1", port: apiPort, path: "/" })) === 200),
		database: async () => result(Boolean(fresh()?.database)),
		replication: async () => {
			const value = fresh();
			return result(Boolean(value?.current && !value.problem), { revision: value?.revision ?? null });
		},
		policy: async () =>
			appsec ? result(Boolean(fresh()?.policyCurrent)) : { code: 404, body: { status: "disabled" } },
		upstreams: async () => {
			// Counts only: addresses of backends are not disclosed
			const targets = status()?.upstreams ?? [];
			const results = [];
			for (let i = 0; i < targets.length; i += 20)
				results.push(...(await Promise.all(targets.slice(i, i + 20).map(tcp))));
			const failed = results.filter((ok) => !ok).length;
			return result(failed === 0, { total: targets.length, failed });
		},
	};
}

export function readStatus(file) {
	return () => {
		try {
			return JSON.parse(readFileSync(file, "utf8"));
		} catch {
			return null;
		}
	};
}

export function createHealthServer(probes) {
	// Each probe runs at most once every two seconds, however often it is requested
	const cache = new Map();
	const run = (name) => {
		const hit = cache.get(name);
		if (hit && Date.now() - hit.time < 2000) return hit.result;
		const value = probes[name]().catch(() => ({ code: 503, body: { status: "failed" } }));
		cache.set(name, { time: Date.now(), result: value });
		return value;
	};
	return createServer(async (req, res) => {
		const name = /^\/health\/([a-z]+)$/.exec(req.url)?.[1];
		const known = name && Object.hasOwn(probes, name) && (req.method === "GET" || req.method === "HEAD");
		const { code, body } = known ? await run(name) : { code: 404, body: { status: "unknown" } };
		res.writeHead(code, { "content-type": "application/json", "cache-control": "no-store" });
		res.end(req.method === "HEAD" ? undefined : JSON.stringify(body));
	});
}

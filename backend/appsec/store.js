// PostgreSQL implementation of the open-appsec "shared storage" HTTP API, which the agent and the smartsync service
// use for learning data. It replaces the upstream smartsync-shared-files service, which keeps the same objects on disk.
// It listens on loopback only: neither the agent nor smartsync can authenticate.
import { createServer, request } from "node:http";
import { open, seal } from "../lib/ha-crypto.js";

export const objectLimit = 32 * 1024 * 1024;

export function objectKey(raw) {
	const key = raw.replace(/\/{2,}/g, "/").replace(/^\//, "");
	if (key.length > 1024 || [...key].some((c) => c < " ")) throw new Error("Invalid object key");
	return key;
}

export const sealObject = (key, body) => seal("appsec-object:" + key, body.toString("base64"));
export const openObject = (key, data) => Buffer.from(open("appsec-object:" + key, data), "base64");

const escapeXml = (value) => value.replace(/[<>&'"]/g, (char) => `&#${char.charCodeAt(0)};`);

function readBody(req) {
	return new Promise((resolve, reject) => {
		const chunks = [];
		let size = 0;
		req.on("data", (chunk) => {
			size += chunk.length;
			if (size > objectLimit) reject(Object.assign(new Error("Object too large"), { status: 413 }));
			else chunks.push(chunk);
		});
		req.on("end", () => resolve(Buffer.concat(chunks)));
		req.on("error", reject);
	});
}

// smartsync is told about new learning data on the same host name the agent uses for storage
function forwardSync(req, res, port) {
	const upstream = request(
		{ host: "127.0.0.1", port, path: req.url, method: req.method, headers: req.headers, timeout: 30000 },
		(reply) => {
			res.writeHead(reply.statusCode, reply.headers);
			reply.pipe(res);
		},
	);
	upstream.on("timeout", () => upstream.destroy(new Error("timeout")));
	upstream.on("error", () => {
		if (!res.headersSent) res.writeHead(503);
		res.end();
	});
	req.pipe(upstream);
}

// The agent posts its metrics to the host it is told the tuning service is at
const metricPaths = new Set(["/api/v1/agents/events", "/api/v1/agents/events/bulk"]);

// `writable` limits what may be stored, for clients that must not change learning data
export function createStore({ query, syncPort = 8080, log = () => {}, onReport, writable = () => true }) {
	return createServer(async (req, res) => {
		const send = (status, body = "", type = "application/json; charset=UTF-8") => {
			res.writeHead(status, { "content-type": type, "content-length": Buffer.byteLength(body) });
			res.end(body);
		};
		try {
			const [path, search = ""] = req.url.split(/\?(.*)/s);
			if (path === "/api/sync") return forwardSync(req, res, syncPort);
			if (!path.startsWith("/api/")) return send(404);
			if (req.method === "POST" && onReport && metricPaths.has(path)) {
				onReport(await readBody(req), String(req.headers["x-tenant-id"] ?? ""));
				return send(200);
			}

			const params = new Map(
				search.split("&").map((pair) => {
					const [name, value = ""] = pair.split(/=(.*)/s);
					return [name, decodeURIComponent(value)];
				}),
			);
			if (req.method === "GET" && path === "/api/" && params.get("list-type") === "2") {
				const { rows } = await query(
					"SELECT key, modified FROM npm_ha.appsec_object WHERE starts_with(key, $1) ORDER BY key",
					[objectKey(params.get("prefix") ?? "")],
				);
				const items = rows.map(
					(row) =>
						`<Contents><Key>${escapeXml(row.key)}</Key><LastModified>${row.modified.toISOString().replace(/\.\d+Z$/, "Z")}</LastModified></Contents>`,
				);
				return send(
					200,
					`<ListBucketResult><KeyCount>${rows.length}</KeyCount>${items.join("")}</ListBucketResult>`,
				);
			}

			const key = objectKey(decodeURIComponent(path.slice("/api/".length)));
			if (!key) return send(404);
			if (req.method === "GET") {
				const { rows } = await query("SELECT data FROM npm_ha.appsec_object WHERE key = $1", [key]);
				return rows.length ? send(200, openObject(key, rows[0].data)) : send(404);
			}
			if (req.method === "PUT") {
				if (!writable(key)) return send(403);
				const body = await readBody(req);
				await query(
					`INSERT INTO npm_ha.appsec_object (key, data) VALUES ($1, $2)
					ON CONFLICT (key) DO UPDATE SET data = excluded.data, modified = now()`,
					[key, sealObject(key, body)],
				);
				return send(200);
			}
			return send(405);
		} catch (err) {
			log(`Learning storage request failed (${err.code || err.name})`);
			if (!res.headersSent) send(err.status ?? 503);
		}
	});
}

// Raw per-window samples are only needed until they have been merged into the processed state
export const prune = (query) =>
	query(
		"DELETE FROM npm_ha.appsec_object WHERE strpos(key, '/window_') > 0 AND modified < now() - interval '8 days'",
	);

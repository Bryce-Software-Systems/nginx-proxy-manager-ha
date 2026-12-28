// Publishes this instance's replication state: to PostgreSQL for administrators, and to tmpfs for the health server,
// which has no database credentials of its own.
import { renameSync, writeFileSync } from "node:fs";
import { hostname } from "node:os";

export const statusFile = "/data/.ha/status.json";

async function upstreams(pool) {
	const hosts = await pool("proxy_host")
		.where({ is_deleted: 0, enabled: 1 })
		.select("forward_host as host", "forward_port as port");
	const streams = await pool("stream")
		.where({ is_deleted: 0, enabled: 1, tcp_forwarding: 1 })
		.select("forwarding_host as host", "forwarding_port as port");
	return [...new Map([...hosts, ...streams].map((item) => [`${item.host}:${item.port}`, item])).values()];
}

export function createReporter({ db, heartbeat, forgetNodes, file = statusFile }) {
	const name = process.env.NPM_NODE_NAME || hostname();
	let targets = [];
	let beatAt = 0;
	return async (revision, problem) => {
		let database = false;
		let current = false;
		try {
			const pool = db();
			const head = await pool("npm_ha.state").first("revision");
			database = true;
			current = BigInt(head.revision) === revision;
			targets = await upstreams(pool);
			if (Date.now() > beatAt) {
				beatAt = Date.now() + 10000;
				await heartbeat(pool, {
					name,
					kind: "npm",
					revision: revision.toString(),
					healthy: current && !problem,
					detail: problem,
				});
				await forgetNodes(pool);
			}
		} catch {
			// The health server reports what could not be confirmed
		}
		const status = {
			time: Date.now(),
			revision: revision.toString(),
			database,
			current,
			problem,
			upstreams: targets,
		};
		try {
			writeFileSync(file + ".new", JSON.stringify(status), { mode: 0o600 });
			renameSync(file + ".new", file);
		} catch {
			// A missing or stale file fails the replication check
		}
	};
}

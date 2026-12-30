// Publishes this instance's replication state: to PostgreSQL for administrators, and to tmpfs for the health server,
// which has no database credentials of its own.
import { readFileSync, renameSync, writeFileSync } from "node:fs";

export const statusFile = "/data/.ha/status.json";
export const agentFile = "/run/npm-appsec/agent.json";

export function agentState() {
	try {
		const value = JSON.parse(readFileSync(agentFile, "utf8"));
		return Date.now() - value.time < 200000 ? value : null;
	} catch {
		return null;
	}
}

async function upstreams(pool) {
	const hosts = await pool("proxy_host")
		.where({ is_deleted: 0, enabled: 1 })
		.select("forward_host as host", "forward_port as port");
	const streams = await pool("stream")
		.where({ is_deleted: 0, enabled: 1, tcp_forwarding: 1 })
		.select("forwarding_host as host", "forwarding_port as port");
	return [...new Map([...hosts, ...streams].map((item) => [`${item.host}:${item.port}`, item])).values()];
}

export const isCurrent = (wanted, applied = {}) =>
	Object.entries(wanted).every(([id, fingerprint]) => applied[id] === fingerprint);

export function createReporter({ db, heartbeat, forgetNodes, file = statusFile }) {
	let targets = [];
	let beatAt = 0;
	return async (revision, problem, { appsec, name, summary, bypassed, inspecting, wanted }) => {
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
				if (appsec) {
					const agent = agentState();
					await heartbeat(pool, {
						name,
						kind: "appsec",
						revision: agent?.revision ?? "0",
						healthy: Boolean(inspecting && agent?.healthy && !agent.error && !bypassed),
						detail: JSON.stringify({
							error: bypassed
								? "Fail-open hosts are not being inspected"
								: agent
									? agent.error || (inspecting ? "" : "Inspection probe failed")
									: "Agent not running",
							hosts: inspecting ? (agent?.hosts ?? {}) : {},
						}),
					});
				}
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
			// Whether every protected host has its wanted WAF policy in force here
			// The sidecar's record outlives a dead agent, so it only counts while the probe shows inspection
			policyCurrent: !appsec || Boolean(inspecting && isCurrent(wanted, agentState()?.hosts)),
			// Traffic health only depends on inspection while a host that fails closed needs it
			// Before the first configuration is active the answer is not known
			wafRequired: revision === 0n || summary.fail_closed > 0,
		};
		try {
			writeFileSync(file + ".new", JSON.stringify(status), { mode: 0o600 });
			renameSync(file + ".new", file);
		} catch {
			// A missing or stale file fails the replication check
		}
	};
}

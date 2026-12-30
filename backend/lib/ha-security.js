// Applies security settings to a candidate Nginx generation and produces the matching open-appsec policy.
import fs from "node:fs";
import path from "node:path";
import { hostsHeader, policyHeader } from "../appsec/policy.js";
import { effectiveHost, nginxHost, policyFingerprints, renderSecurityPolicy } from "../appsec/security.js";

const serverNames = (text) => /^\s*server_name ([^;]+);/m.exec(text)?.[1].trim().split(/\s+/) ?? [];

// `dir` is a staged generation whose files have been copied to dir/compiled. Hosts listed in `bypass` are compiled
// without inspection, which only happens for hosts that chose to fail open.
export function applySecurity(dir, security, { appsec, bypass = new Set() }) {
	const folder = path.join(dir, "compiled", "proxy_host");
	const http = [];
	const hosts = [];
	for (const name of fs.existsSync(folder) ? fs.readdirSync(folder).sort() : []) {
		const match = /^(\d+)\.conf$/.exec(name);
		if (!match) continue;
		const id = Number(match[1]);
		const file = path.join(folder, name);
		const text = fs.readFileSync(file, "utf8");
		const settings = effectiveHost(security, id);
		let caFile;
		if (settings.client_ca) {
			caFile = path.join(dir, "compiled", `client-ca-${id}.pem`);
			fs.writeFileSync(caFile, settings.client_ca, { mode: 0o600 });
		}
		const parts = nginxHost(security, id, { appsec, inspect: !bypass.has(id), caFile });
		http.push(...parts.http);
		if (parts.server.length) {
			const lines = parts.server.map((line) => `  ${line}`).join("\n");
			// The function form keeps $ sequences in the directives literal
			fs.writeFileSync(
				file,
				text.replace(/^server \{$/m, (opening) => `${opening}\n${lines}`),
				{ mode: 0o600 },
			);
		}
		hosts.push({ id, domains: serverNames(text) });
	}
	fs.writeFileSync(path.join(dir, "compiled", "security.http"), `${http.join("\n")}\n`, { mode: 0o600 });
	if (appsec)
		fs.writeFileSync(
			path.join(dir, "local_policy.yaml"),
			hostsHeader(policyFingerprints(security, hosts)) + renderSecurityPolicy(security, hosts),
			{ mode: 0o600 },
		);
	const enabled = hosts.map(({ id }) => ({ id, ...effectiveHost(security, id) })).filter((host) => host.waf.enabled);
	return {
		protected: enabled.length,
		fail_open: enabled.filter((host) => host.effective.fail_open).map((host) => host.id),
		fail_closed: enabled.filter((host) => !host.effective.fail_open).length,
	};
}

export function policyFor(dir, revision) {
	try {
		return policyHeader(revision) + fs.readFileSync(path.join(dir, "local_policy.yaml"), "utf8");
	} catch {
		return null;
	}
}

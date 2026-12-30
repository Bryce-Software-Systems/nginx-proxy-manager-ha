// Optional PROXY protocol listeners for load balancers that pass TCP through, such as HAProxy or Tailscale.
//
// Nginx takes the client address from one place per server block, so every compiled server block gets a twin that
// listens on the PROXY protocol ports. The blocks for ports 80 and 443 are not changed.
import fs from "node:fs";
import path from "node:path";
import { isCidr } from "../appsec/security.js";
import { global as logger } from "../logger.js";

const hostFolders = ["default_host", "proxy_host", "redirection_host", "dead_host"];
// Taken by the proxy, management, health and internal listeners
const reserved = [80, 81, 443, 3000, 8089, 8091, 8190];
// Every listen directive, wherever it starts on its line
const listen = /(^|[;{}])([\t ]*)listen[\t ]+([^;#{}]+);/gm;

// The caller only reports that the configuration failed, so say why. None of these reasons contain secrets.
function refuse(reason) {
	logger.error(reason);
	throw new Error(reason);
}

export function proxyProtocolSettings(env = process.env) {
	const trusted = (env.NPM_PROXY_PROTOCOL_TRUSTED ?? "")
		.split(",")
		.map((item) => item.trim())
		.filter(Boolean);
	if (!trusted.length) {
		if (env.NPM_PROXY_PROTOCOL_HTTP_PORT || env.NPM_PROXY_PROTOCOL_HTTPS_PORT)
			refuse("PROXY protocol ports need NPM_PROXY_PROTOCOL_TRUSTED");
		return null;
	}
	// A prefix of 0 would let anyone choose their client address
	if (trusted.some((item) => !isCidr(item) || /\/0+$/.test(item))) refuse("Invalid NPM_PROXY_PROTOCOL_TRUSTED");
	const taken = [...reserved, Number(env.NPM_ADMIN_PORT || 81)];
	const port = (name, fallback) => {
		const value = env[name] || String(fallback);
		const number = Number(value);
		if (!/^\d{1,5}$/.test(value) || number < 1 || number > 65535 || taken.includes(number))
			refuse(`Invalid ${name}`);
		return number;
	};
	const http = port("NPM_PROXY_PROTOCOL_HTTP_PORT", 8080);
	const https = port("NPM_PROXY_PROTOCOL_HTTPS_PORT", 8443);
	if (http === https) refuse("PROXY protocol ports must differ");
	return { trusted, http, https };
}

// The port of one listen directive, or null for UDP and unix sockets
function tcpPort(parameters) {
	const [address, ...options] = parameters.trim().split(/\s+/);
	if (address.startsWith("unix:") || options.includes("quic") || options.includes("udp")) return null;
	if (/^\d+$/.test(address)) return Number(address);
	const match = /:(\d+)$/.exec(address);
	return match ? Number(match[1]) : 80;
}

// The same server blocks on the PROXY protocol ports. Listeners on any other port stay with the original only.
export function twin(text, settings, clear = []) {
	const ports = { 80: settings.http, 443: settings.https };
	const moved = text.replace(listen, (_, before, space, parameters) => {
		const port = ports[tcpPort(parameters)];
		if (!port) return before;
		const [address, ...options] = parameters.trim().split(/\s+/);
		const target = address.replace(/(^|:)(80|443)$/, `$1${port}`);
		const kept = options.filter((option) => option !== "proxy_protocol");
		return `${before}${space}listen ${[target, ...kept, "proxy_protocol"].join(" ")};`;
	});
	const guard = [
		...settings.trusted.map((range) => `set_real_ip_from ${range};`),
		"real_ip_header proxy_protocol;",
		// Redirects must not name the internal port
		"port_in_redirect off;",
		// First in the server block, so nothing answers a peer that is not a load balancer
		"if ($npm_proxy_protocol_peer = 0) { return 444; }",
		// The client wrote these, the load balancer passes the connection through untouched
		`more_clear_input_headers ${["X-Forwarded-For", "X-Real-IP", ...clear].join(" ")};`,
	];
	let servers = 0;
	const guarded = moved.replace(/^[\t ]*server[\t ]*\{/gm, (opening) => {
		servers++;
		return `${opening}\n${guard.map((line) => `  ${line}`).join("\n")}`;
	});
	// Never publish a listener that is not restricted
	if (moved !== text && !servers) refuse("Unexpected server block layout");
	return guarded;
}

function confFiles(dir) {
	if (!fs.existsSync(dir)) return [];
	return fs
		.readdirSync(dir, { recursive: true })
		.filter((name) => name.endsWith(".conf"))
		.sort()
		.map((name) => path.join(dir, name));
}

// Adds the twins to a compiled generation. Returns the lines for the top of the http block of nginx.conf.
export function applyProxyProtocol(dir, settings, { fallback, clear = [] }) {
	if (!settings) return [];
	const compiled = path.join(dir, "compiled");
	// An existing listener on one of these ports would silently start expecting a PROXY header
	for (const file of confFiles(compiled)) {
		for (const [, , , parameters] of fs.readFileSync(file, "utf8").matchAll(listen)) {
			const port = tcpPort(parameters);
			if (port === settings.http || port === settings.https)
				refuse(`PROXY protocol port ${port} is already in use by a host or stream`);
		}
	}
	for (const folder of hostFolders) {
		for (const file of confFiles(path.join(compiled, folder))) {
			const text = fs.readFileSync(file, "utf8");
			fs.writeFileSync(file, `${text}\n# PROXY protocol listeners\n${twin(text, settings, clear)}`, {
				mode: 0o600,
			});
		}
	}
	// The built-in default servers, so an unknown name on these ports never reaches a proxy host. They sort first
	// among the default sites, which are included after the log formats and may still claim the default.
	fs.writeFileSync(
		path.join(compiled, "default_host", "0-proxy-protocol.conf"),
		twin(fs.readFileSync(fallback, "utf8"), settings, clear),
		{ mode: 0o600 },
	);
	const ranges = settings.trusted.map((range) => `${range} 1;`).join(" ");
	return [`geo $realip_remote_addr $npm_proxy_protocol_peer { default 0; ${ranges} }`];
}

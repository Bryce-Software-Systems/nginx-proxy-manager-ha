// Security settings of proxy hosts. They are part of the encrypted configuration snapshot, so every instance activates
// Nginx and WAF settings together, per revision.
import { createHash, X509Certificate } from "node:crypto";
import { isIP } from "node:net";
import { buildPolicy, defaultPolicy, PolicyError, parsePolicy } from "./policy.js";

export class SecurityError extends Error {}

export const builtinPolicies = {
	recommended: { name: "Recommended", mode: "prevent", confidence: "high" },
	strict: { name: "Strict", mode: "prevent", confidence: "medium" },
	monitor: { name: "Monitor only", mode: "detect", confidence: "high" },
};

// Version 2 turned inheritance of the global policy on for new hosts. Version 3 made the enforcement mode and the
// failure behaviour global settings of their own.
const securityVersion = 3;

export const defaultSecurity = (base = defaultPolicy) => ({
	version: securityVersion,
	defaults: { protect_new_hosts: true, policy: "recommended", mode: "prevent", fail_open: false, retention_days: 30 },
	policies: {},
	hosts: {},
	base,
});

// Settings as stored by an earlier release. Inheritance is switched on once; switching it off afterwards sticks.
// Nothing changes how a host is treated: the global mode is taken from the policy that used to decide it, and the
// policy id is kept, so replicas of the earlier release resolve the same during a rolling update.
export function upgradeSecurity(security) {
	if (!security) return defaultSecurity();
	if (security.version >= securityVersion) return security;
	const defaults = { ...security.defaults };
	if (!(security.version >= 2)) defaults.protect_new_hosts = true;
	defaults.mode = allPolicies(security)[defaults.policy]?.mode ?? "prevent";
	defaults.fail_open = false;
	// Every host used to have its own failure behaviour, closed unless chosen otherwise. Hosts that follow the
	// global policy and still have that default now follow the global failure behaviour, which starts out closed.
	const hosts = Object.fromEntries(
		Object.entries(security.hosts ?? {}).map(([id, host]) => {
			const waf = { ...defaultHost().waf, ...host.waf };
			const follows = !waf.enabled || (waf.policy === null && waf.mode === "policy");
			return [id, follows && waf.fail_open === false ? { ...host, waf: { ...waf, fail_open: null } } : host];
		}),
	);
	return { ...security, version: securityVersion, defaults, hosts };
}

export const defaultHost = () => ({
	// policy, mode "policy" and fail_open null follow the global settings
	waf: { enabled: false, policy: null, mode: "policy", fail_open: null, exceptions: [] },
	rate_limit: { requests_per_second: 0, burst: 0 },
	connection_limit: 0,
	ip_allow: [],
	ip_deny: [],
	headers: { content_type_options: false, frame_options: "", referrer_policy: "" },
	max_body_mb: 0,
	verify_backend_tls: false,
	client_ca: "",
});

export const protectedHost = () => {
	const host = defaultHost();
	host.waf.enabled = true;
	return host;
};

// Whether a host follows the global policy, has its own, or is not inspected
export const hostConfiguration = ({ waf }) => {
	if (!waf.enabled) return "disabled";
	return waf.policy === null && waf.mode === "policy" ? "inherit" : "custom";
};

// Makes hosts follow the global policy. Exceptions, the failure behaviour and every other setting stay as they are.
export function inheritGlobalPolicy(security, ids) {
	for (const id of ids) {
		const { effective, ...host } = effectiveHost(security, id);
		security.hosts[id] = { ...host, waf: { ...host.waf, enabled: true, policy: null, mode: "policy" } };
	}
}

export const allPolicies = (security) => ({ ...builtinPolicies, ...security.policies });

const require_ = (ok, message) => {
	if (!ok) throw new SecurityError(message);
};
const integer = (value, max, name) =>
	require_(Number.isInteger(value) && value >= 0 && value <= max, `${name} must be between 0 and ${max}`);
const onlyKeys = (value, template, name) => {
	require_(value !== null && typeof value === "object" && !Array.isArray(value), `${name} must be an object`);
	for (const key of Object.keys(value)) require_(Object.hasOwn(template, key), `${name}.${key} is not a setting`);
};

export function isCidr(value) {
	if (typeof value !== "string") return false;
	const [address, prefix, extra] = value.split("/");
	const family = isIP(address);
	if (!family || extra !== undefined || address.includes("%")) return false;
	return prefix === undefined || (/^\d{1,3}$/.test(prefix) && Number(prefix) <= (family === 4 ? 32 : 128));
}

const exceptionValue = {
	url: (value) => /^\/[\x21-\x7e]{0,500}$/.test(value),
	source_ip: isCidr,
	parameter: (value) => /^[A-Za-z0-9_.[\]-]{1,128}$/.test(value),
};

export function validateHost(input, security) {
	const template = defaultHost();
	onlyKeys(input, template, "host");
	const host = { ...template, ...input };
	onlyKeys(host.waf, template.waf, "waf");
	host.waf = { ...template.waf, ...host.waf };
	const { waf } = host;
	require_(typeof waf.enabled === "boolean", "waf.enabled must be a boolean");
	require_(waf.fail_open === null || typeof waf.fail_open === "boolean", "waf.fail_open must be a boolean or null");
	require_(waf.policy === null || Object.hasOwn(allPolicies(security), waf.policy), "Unknown security policy");
	require_(["policy", "prevent", "detect"].includes(waf.mode), "waf.mode must be policy, prevent or detect");
	require_(Array.isArray(waf.exceptions) && waf.exceptions.length <= 100, "Too many exceptions");
	for (const item of waf.exceptions)
		require_(
			Object.hasOwn(exceptionValue, item?.type) &&
				typeof item.value === "string" &&
				exceptionValue[item.type](item.value),
			"Invalid exception",
		);
	onlyKeys(host.rate_limit, template.rate_limit, "rate_limit");
	host.rate_limit = { ...template.rate_limit, ...host.rate_limit };
	integer(host.rate_limit.requests_per_second, 100000, "Requests per second");
	integer(host.rate_limit.burst, 100000, "Burst");
	integer(host.connection_limit, 100000, "Connection limit");
	integer(host.max_body_mb, 102400, "Request size");
	for (const list of [host.ip_allow, host.ip_deny])
		require_(Array.isArray(list) && list.length <= 1000 && list.every(isCidr), "Invalid IP address or range");
	onlyKeys(host.headers, template.headers, "headers");
	host.headers = { ...template.headers, ...host.headers };
	require_(typeof host.headers.content_type_options === "boolean", "content_type_options must be a boolean");
	require_(["", "DENY", "SAMEORIGIN"].includes(host.headers.frame_options), "Invalid frame option");
	require_(
		["", "no-referrer", "same-origin", "strict-origin", "strict-origin-when-cross-origin"].includes(
			host.headers.referrer_policy,
		),
		"Invalid referrer policy",
	);
	require_(typeof host.verify_backend_tls === "boolean", "verify_backend_tls must be a boolean");
	require_(typeof host.client_ca === "string" && host.client_ca.length <= 32768, "Invalid client CA");
	if (host.client_ca) {
		const blocks = host.client_ca.match(/-----BEGIN CERTIFICATE-----[A-Za-z0-9+/=\s]+-----END CERTIFICATE-----/g);
		require_(blocks, "Client CA must be PEM certificates");
		try {
			for (const block of blocks) new X509Certificate(block);
		} catch {
			throw new SecurityError("Client CA must be PEM certificates");
		}
		host.client_ca = `${blocks.join("\n")}\n`;
	}
	return host;
}

// Global settings as edited by an administrator. Host entries are edited one at a time.
export function validateGlobal({ defaults, policies, base }) {
	const template = defaultSecurity().defaults;
	onlyKeys(defaults, template, "defaults");
	const merged = { ...template, ...defaults };
	require_(typeof merged.protect_new_hosts === "boolean", "protect_new_hosts must be a boolean");
	require_(["prevent", "detect"].includes(merged.mode), "Invalid enforcement mode");
	require_(typeof merged.fail_open === "boolean", "fail_open must be a boolean");
	integer(merged.retention_days, 3650, "Retention");
	require_(merged.retention_days >= 1, "Retention must be at least one day");
	require_(
		policies !== null && typeof policies === "object" && Object.keys(policies).length <= 50,
		"Invalid policies",
	);
	// Ids are object keys in the API, which clients may case-convert: letters and digits only
	for (const [id, policy] of Object.entries(policies)) {
		require_(/^[a-z][a-z0-9]{0,39}$/.test(id) && !Object.hasOwn(builtinPolicies, id), `Invalid policy id ${id}`);
		onlyKeys(policy, builtinPolicies.recommended, "policy");
		require_(typeof policy.name === "string" && policy.name.trim() && policy.name.length <= 80, "Invalid name");
		require_(["prevent", "detect"].includes(policy.mode), "Invalid policy mode");
		require_(["critical", "high", "medium"].includes(policy.confidence), "Invalid confidence");
	}
	require_(
		Object.hasOwn(builtinPolicies, merged.policy) || Object.hasOwn(policies, merged.policy),
		"Unknown default",
	);
	try {
		parsePolicy(base);
	} catch (err) {
		if (err instanceof PolicyError) throw new SecurityError(err.message);
		throw err;
	}
	return { defaults: merged, policies, base };
}

export function effectiveHost(security, id) {
	const base = defaultHost();
	const stored = security.hosts[id];
	const host = { ...base, ...stored, waf: { ...base.waf, ...stored?.waf } };
	const policies = allPolicies(security);
	const key = host.waf.policy ?? security.defaults.policy;
	const policy = policies[key] ?? builtinPolicies.recommended;
	// A policy chosen for the host brings its own mode; otherwise the global enforcement mode applies
	const inherited = host.waf.policy === null ? security.defaults.mode : policy.mode;
	const mode = host.waf.mode === "policy" ? (inherited ?? policy.mode) : host.waf.mode;
	const fail_open = host.waf.fail_open ?? security.defaults.fail_open ?? false;
	return { ...host, effective: { policy: key, name: policy.name, mode, confidence: policy.confidence, fail_open } };
}

// Settings for hosts imported together with a local_policy.yaml. hosts: rows of proxy_host.
export function importedSecurity(base, hosts) {
	const { policies } = parsePolicy(base);
	const security = defaultSecurity(base);
	security.defaults.protect_new_hosts = true;
	for (const { id, domain_names } of hosts) {
		const domains = typeof domain_names === "string" ? JSON.parse(domain_names) : domain_names;
		const modes = domains.map((domain) => {
			const rule = policies["specific-rules"]?.find((item) => item.host === domain);
			return rule?.mode ?? policies.default.mode ?? "prevent";
		});
		if (modes.every((mode) => mode.startsWith("inactive"))) continue;
		security.hosts[id] = protectedHost();
		if (!modes.some((mode) => mode.startsWith("prevent"))) security.hosts[id].waf.mode = "detect";
	}
	return security;
}

// What an instance's agent has to have applied for a host's WAF settings to be in force there. Domains are compared
// as a set, so that the backend can compute the same value from the database.
export function hostFingerprint(security, id, domains) {
	const { waf, effective } = effectiveHost(security, id);
	const value = [security.base, [...domains].sort(), effective.mode, effective.confidence, waf.exceptions];
	return createHash("sha256").update(JSON.stringify(value)).digest("hex").slice(0, 16);
}

export function policyFingerprints(security, hosts) {
	const protectedHosts = hosts.filter(({ id }) => effectiveHost(security, id).waf.enabled);
	return Object.fromEntries(protectedHosts.map(({ id, domains }) => [id, hostFingerprint(security, id, domains)]));
}

// hosts: [{ id, domains }] of the enabled proxy hosts
export function renderSecurityPolicy(security, hosts) {
	const protectedHosts = [];
	for (const { id, domains } of hosts) {
		const host = effectiveHost(security, id);
		if (host.waf.enabled) protectedHosts.push({ id, domains, ...host.effective, exceptions: host.waf.exceptions });
	}
	return buildPolicy(security.base, protectedHosts);
}

// Directives for one proxy host: `http` goes into the http block, `server` into the host's server block.
export function nginxHost(security, id, { appsec, inspect, caFile }) {
	const host = effectiveHost(security, id);
	const http = [];
	const server = [];
	const name = `npm_sec_${Number(id)}`;
	if (appsec && inspect && host.waf.enabled) {
		server.push("cp-nano-nginx-attachment on;");
		if (host.effective.fail_open) server.push("cp-nano-fail-open on;");
	}
	const { requests_per_second, burst } = host.rate_limit;
	if (requests_per_second) {
		http.push(`limit_req_zone $binary_remote_addr zone=${name}_req:2m rate=${requests_per_second}r/s;`);
		server.push(`limit_req zone=${name}_req${burst ? ` burst=${burst} nodelay` : ""};`, "limit_req_status 429;");
	}
	if (host.connection_limit) {
		http.push(`limit_conn_zone $binary_remote_addr zone=${name}_conn:2m;`);
		server.push(`limit_conn ${name}_conn ${host.connection_limit};`, "limit_conn_status 429;");
	}
	const list = (variable, ranges, fallback, value) => {
		if (!ranges.length) return;
		http.push(`geo $${variable} { default ${fallback}; ${ranges.map((range) => `${range} ${value};`).join(" ")} }`);
		server.push(`if ($${variable}) { return 403; }`);
	};
	list(`${name}_deny`, host.ip_deny, 0, 1);
	list(`${name}_notallowed`, host.ip_allow, 1, 0);
	if (host.headers.content_type_options) server.push('more_set_headers "X-Content-Type-Options: nosniff";');
	if (host.headers.frame_options) server.push(`more_set_headers "X-Frame-Options: ${host.headers.frame_options}";`);
	if (host.headers.referrer_policy)
		server.push(`more_set_headers "Referrer-Policy: ${host.headers.referrer_policy}";`);
	if (host.max_body_mb) server.push(`client_max_body_size ${host.max_body_mb}m;`);
	if (host.verify_backend_tls)
		server.push(
			"proxy_ssl_verify on;",
			"proxy_ssl_verify_depth 5;",
			"proxy_ssl_server_name on;",
			"proxy_ssl_trusted_certificate /etc/ssl/certs/ca-certificates.crt;",
		);
	if (host.client_ca && caFile) {
		// Checked per server block, so that plain HTTP cannot be used to get around it
		http.push(
			`map "$ssl_client_verify:$request_uri" $${name}_mtls { default 1; "~^SUCCESS:" 0; "~^[^:]*:/\\.well-known/acme-challenge/" 0; }`,
		);
		server.push(
			`ssl_client_certificate ${caFile};`,
			"ssl_verify_client optional;",
			"ssl_verify_depth 3;",
			`if ($${name}_mtls) { return 403; }`,
		);
	}
	return { http, server };
}

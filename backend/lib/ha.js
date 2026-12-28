import { X509Certificate } from "node:crypto";
import { readFileSync } from "node:fs";
import { createSecureContext } from "node:tls";

function flag(value, name, fallback) {
	if (value === undefined) return fallback;
	if (value === "true" || value === "false") return value === "true";
	throw new Error(`${name} must be true or false`);
}

export const haEnabled = flag(process.env.NPM_HA_ENABLED, "NPM_HA_ENABLED", false);

// open-appsec inspection, supplied by the agent container next to this one
export const appsecEnabled = haEnabled && flag(process.env.NPM_APPSEC, "NPM_APPSEC", false);

export function secret(env, name) {
	const file = env[`${name}__FILE`];
	if (!file) return env[name];
	try {
		const value = readFileSync(file, "utf8").replace(/\r?\n$/, "");
		if (env[name] !== undefined && env[name] !== value) throw new Error();
		return value;
	} catch {
		throw new Error(`Check ${name}__FILE and conflicting settings`);
	}
}

export function postgresOptions(env) {
	const values = new Map();
	const read = (key) => {
		if (!values.has(key)) values.set(key, secret(env, `DB_POSTGRES_${key}`));
		return values.get(key);
	};
	function number(key, fallback, min = 1, max = 2147483647) {
		const value = read(key) ?? String(fallback);
		if (!/^\d+$/.test(value) || Number(value) < min || Number(value) > max)
			throw new Error(`Invalid DB_POSTGRES_${key}`);
		return Number(value);
	}
	if (Object.keys(env).some((key) => /^(DB_MYSQL_|DB_SQLITE_|DB_MARIADB_)/.test(key)))
		throw new Error("Experimental HA requires PostgreSQL only. Remove other database settings.");
	for (const key of ["HOST", "NAME", "USER", "PASSWORD"])
		if (!read(key)?.trim()) throw new Error(`HA requires DB_POSTGRES_${key}`);
	if (read("HOST").includes("/") || read("HOST").includes("@"))
		throw new Error("DB_POSTGRES_HOST requires a hostname or IP address");
	if (env.DEBUG || env.NODE_DEBUG) throw new Error("Unset DEBUG and NODE_DEBUG for HA to protect credentials");
	const min = number("POOL_MIN", 0, 0, 100);
	const max = number("POOL_MAX", 5, 1, 100);
	if (min > max) throw new Error("DB_POSTGRES_POOL_MIN exceeds maximum");
	const ca = read("SSL_CA");
	let ssl = false;
	if (flag(read("SSL"), "DB_POSTGRES_SSL", true)) {
		if (ca !== undefined) {
			try {
				new X509Certificate(ca);
				createSecureContext({ ca });
			} catch {
				throw new Error("Invalid DB_POSTGRES_SSL_CA");
			}
		}
		ssl = { rejectUnauthorized: true, ...(ca ? { ca } : {}) };
	} else if (ca !== undefined) throw new Error("DB_POSTGRES_SSL_CA requires TLS");
	return {
		engine: "pg",
		host: read("HOST"),
		user: read("USER"),
		password: read("PASSWORD"),
		name: read("NAME"),
		port: number("PORT", 5432, 1, 65535),
		ssl,
		connectionTimeoutMillis: number("CONNECT_TIMEOUT_MS", 5000),
		acquireConnectionTimeout: number("ACQUIRE_TIMEOUT_MS", 10000),
		pool: { min, max, idleTimeoutMillis: number("IDLE_TIMEOUT_MS", 30000) },
	};
}

export function retryDelay(attempt) {
	const ceiling = Math.min(30000, 1000 * 2 ** Math.min(attempt, 5));
	return Math.floor(ceiling * (0.5 + Math.random() / 2));
}

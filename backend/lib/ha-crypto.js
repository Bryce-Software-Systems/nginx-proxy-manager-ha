import { createCipheriv, createDecipheriv, hkdfSync, randomBytes } from "node:crypto";
import { secret } from "./ha.js";

let key;
let cluster;
export function unlock(id) {
	if (cluster && id !== cluster) throw new Error("Unexpected cluster identity");
	const encoded = secret(process.env, "NPM_HA_KEY")?.trim();
	if (!encoded || !/^[a-f0-9]{64}$/i.test(encoded)) throw new Error("NPM_HA_KEY requires 32 random bytes in hex");
	key = hkdfSync("sha256", Buffer.from(encoded, "hex"), id, "npm-ha-state-v1", 32);
	cluster = id;
}

function context(purpose) {
	if (!key) throw new Error("HA key unavailable");
	return Buffer.from(JSON.stringify([1, cluster, purpose]));
}

export function seal(purpose, value) {
	const aad = context(purpose);
	const iv = randomBytes(12);
	const cipher = createCipheriv("aes-256-gcm", key, iv);
	cipher.setAAD(aad);
	const data = Buffer.concat([cipher.update(JSON.stringify(value)), cipher.final()]);
	return "v1:" + Buffer.concat([iv, cipher.getAuthTag(), data]).toString("base64");
}

export function open(purpose, envelope) {
	const aad = context(purpose);
	if (typeof envelope !== "string" || !envelope.startsWith("v1:")) throw new Error("Expected encrypted HA state");
	const data = Buffer.from(envelope.slice(3), "base64");
	if (data.length < 29) throw new Error("Truncated HA state");
	const decipher = createDecipheriv("aes-256-gcm", key, data.subarray(0, 12));
	decipher.setAAD(aad);
	decipher.setAuthTag(data.subarray(12, 28));
	return JSON.parse(Buffer.concat([decipher.update(data.subarray(28)), decipher.final()]).toString());
}

// Binary values that are too large to carry as base64 JSON: iv, tag, then ciphertext
export function sealBytes(purpose, value) {
	const aad = context(purpose);
	const iv = randomBytes(12);
	const cipher = createCipheriv("aes-256-gcm", key, iv);
	cipher.setAAD(aad);
	const data = Buffer.concat([cipher.update(value), cipher.final()]);
	return Buffer.concat([iv, cipher.getAuthTag(), data]);
}

export function openBytes(purpose, data) {
	const aad = context(purpose);
	if (!Buffer.isBuffer(data) || data.length < 28) throw new Error("Truncated HA data");
	const decipher = createDecipheriv("aes-256-gcm", key, data.subarray(0, 12));
	decipher.setAAD(aad);
	decipher.setAuthTag(data.subarray(12, 28));
	return Buffer.concat([decipher.update(data.subarray(28)), decipher.final()]);
}

// Keep public search columns and bcrypt password hashes in their original formats.
export const protectedFields = {
	certificate: ["meta"],
	auth: ["meta"],
	setting: ["meta"],
	audit_log: ["meta"],
	access_list_auth: ["password"],
	proxy_host: ["advanced_config", "locations", "meta"],
	redirection_host: ["advanced_config", "meta"],
	dead_host: ["advanced_config", "meta"],
	stream: ["advanced_config", "meta"],
};

// Quick certificate creation also hands its input metadata to the host and audit models.
// Only the encrypted certificate record should retain reusable provider credentials.
function scrub(value) {
	return JSON.parse(
		JSON.stringify(value, (name, item) =>
			["dns_provider_credentials", "certificate_key", "password", "totp_secret", "totp_pending_secret"].includes(
				name,
			)
				? undefined
				: item,
		),
	);
}

export function protect(table, row, decrypt = false) {
	for (const field of protectedFields[table] ?? []) {
		let value = row[field];
		if (value == null || value === "") continue;
		const purpose = table + "." + field;
		if (field === "meta" && (table.endsWith("_host") || table === "stream")) {
			row[field] = scrub(value);
			continue;
		}
		if (field === "locations") {
			// Keep access_list_id visible to the existing JSONB membership query.
			row[field] = value.map((location) => {
				const directive = location.advanced_config;
				if (!directive) return location;
				const transform = decrypt ? open : seal;
				return { ...location, advanced_config: transform("proxy_host.locations.advanced_config", directive) };
			});
			continue;
		}
		if (table === "audit_log" && !decrypt) value = scrub(value);
		if (decrypt) {
			row[field] = open(purpose, field === "meta" ? value.encrypted : value);
			if (table === "audit_log") row[field] = scrub(row[field]);
		} else {
			const encrypted = seal(purpose, value);
			row[field] = field === "meta" ? { encrypted } : encrypted;
		}
	}
	return row;
}

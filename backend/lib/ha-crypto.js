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

// Keep public search columns and bcrypt password hashes in their original formats.
export const protectedFields = {
	certificate: ["meta"],
	auth: ["meta"],
	setting: ["meta"],
	audit_log: ["meta"],
	access_list_auth: ["password"],
	proxy_host: ["advanced_config"],
	redirection_host: ["advanced_config"],
	dead_host: ["advanced_config"],
	stream: ["advanced_config"],
};

export function protect(table, row, decrypt = false) {
	for (const field of protectedFields[table] ?? []) {
		const value = row[field];
		if (value == null || value === "") continue;
		const purpose = table + "." + field;
		if (decrypt) {
			row[field] = open(purpose, field === "meta" ? value.encrypted : value);
		} else {
			const encrypted = seal(purpose, value);
			row[field] = field === "meta" ? { encrypted } : encrypted;
		}
	}
	return row;
}

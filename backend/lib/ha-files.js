import { createPrivateKey, createPublicKey, generateKeyPairSync, randomUUID } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { parsePolicy } from "../appsec/policy.js";
import { defaultSecurity, importedSecurity } from "../appsec/security.js";
import { objectKey, sealObject } from "../appsec/store.js";
import { appsecEnabled } from "./ha.js";
import { convertSqlite } from "./ha-convert.js";
import { open, protect, protectedFields, seal, unlock } from "./ha-crypto.js";
import { bypassesInspection, instanceConf } from "./ha-nginx.js";
import { applyProxyProtocol, proxyProtocolSettings } from "./ha-proxy-protocol.js";
import { applySecurity } from "./ha-security.js";
import { runValidator } from "./ha-validator.js";

const base = "/data/.ha";
const directories = ["nginx", "access", "custom_ssl", "letsencrypt"];
const empty = [
	"default_host",
	"default_www",
	"proxy_host",
	"redirection_host",
	"stream",
	"dead_host",
	"temp",
	"custom",
];
const limit = 32 * 1024 * 1024;

function validLink(name, target) {
	return (
		/^letsencrypt\/live\/npm-\d+\/(fullchain|chain|cert|privkey)\.pem$/.test(name) &&
		!path.isAbsolute(target) &&
		/^letsencrypt\/archive\/npm-\d+\/(fullchain|chain|cert|privkey)\d+\.pem$/.test(
			path.normalize(path.join(path.dirname(name), target)),
		)
	);
}

// Only capture durable files. Never follow symlinks or package logs, process locks or scratch credentials.
export function capture(root) {
	const files = {};
	let size = 0;
	function visit(name) {
		const filename = path.join(root, name);
		const stat = fs.lstatSync(filename);
		if (stat.isDirectory()) {
			for (const child of fs.readdirSync(filename).sort()) {
				if (
					child.startsWith(".") ||
					child.endsWith(".err") ||
					name === "nginx/temp" ||
					(name === "letsencrypt" && child === "credentials")
				)
					continue;
				visit(name + "/" + child);
			}
		} else if (stat.isSymbolicLink()) {
			const link = fs.readlinkSync(filename);
			if (!validLink(name, link)) throw new Error("Unexpected HA asset symlink");
			files[name] = { link };
		} else {
			size += stat.size;
			if (!stat.isFile() || size > limit) throw new Error("Invalid or oversized HA assets");
			files[name] = { data: fs.readFileSync(filename, "base64") };
		}
	}
	for (const name of directories) {
		if (fs.existsSync(path.join(root, name))) visit(name);
	}
	return files;
}

function verifyKeys(keys) {
	const expected = createPublicKey(createPrivateKey(keys.key)).export({ type: "spki", format: "der" });
	if (!expected.equals(createPublicKey(keys.pub).export({ type: "spki", format: "der" })))
		throw new Error("JWT keys do not match");
}

export async function initializeState(trx, identity) {
	unlock(identity);
	const row = await trx("npm_ha.state").first();
	if (row) {
		verifyKeys(open("state:" + row.revision, row.payload).keys);
		return;
	}
	const source = process.env.NPM_HA_IMPORT;
	if (source) await convertSqlite(trx, source);
	if (!source) {
		for (const table of ["proxy_host", "dead_host", "redirection_host", "stream", "access_list", "certificate"]) {
			if (await trx(table).where({ is_deleted: 0 }).first())
				throw new Error("Existing installation needs asset import");
		}
	}
	const keys = source
		? JSON.parse(fs.readFileSync(path.join(source, "keys.json"), "utf8"))
		: generateKeyPairSync("rsa", {
				modulusLength: 3072,
				privateKeyEncoding: { type: "pkcs8", format: "pem" },
				publicKeyEncoding: { type: "spki", format: "pem" },
			});
	const pair = source ? keys : { key: keys.privateKey, pub: keys.publicKey };
	verifyKeys(pair);
	const files = source ? capture(source) : {};
	if (source) {
		for (const table of ["proxy_host", "redirection_host", "dead_host", "stream"]) {
			for (const { id } of await trx(table).where({ is_deleted: 0, enabled: 1 }).select("id"))
				if (!files["nginx/" + table + "/" + id + ".conf"]) throw new Error("Missing imported host");
		}
		for (const { id, provider } of await trx("certificate").where({ is_deleted: 0 }).select("id", "provider")) {
			const folder = (provider === "letsencrypt" ? "letsencrypt/live/" : "custom_ssl/") + "npm-" + id;
			for (const name of ["fullchain.pem", "privkey.pem"])
				if (!files[folder + "/" + name]) throw new Error("Missing imported certificate");
		}
	}
	for (const [table, fields] of Object.entries(protectedFields)) {
		const columns = await trx(table).columnInfo();
		const selected = fields.filter((name) => columns[name]);
		if (!selected.length) continue;
		for (const { id, ...data } of await trx(table).select("id", ...selected)) {
			const fields = protect(table, data);
			if (fields.locations) fields.locations = JSON.stringify(fields.locations);
			await trx(table).where({ id }).update(fields);
		}
	}
	const security = await importSecurity(trx, source);
	await trx("npm_ha.state").insert({ payload: seal("state:1", { keys: pair, files, security }) });
	await importLearning(trx, source);
}

// An existing local_policy.yaml becomes the base policy. The installation it comes from inspected every host, so the
// imported hosts stay protected: migrating must never remove protection without anyone deciding that.
async function importSecurity(trx, source) {
	const file = source && path.join(source, "local_policy.yaml");
	if (!file || !fs.existsSync(file)) return defaultSecurity();
	const hosts = await trx("proxy_host").where({ is_deleted: 0 }).select("id", "domain_names");
	return importedSecurity(fs.readFileSync(file, "utf8"), hosts);
}

// Learning data from an upstream smartsync-shared-files volume (its /db directory)
async function importLearning(trx, source) {
	const storage = source && path.join(source, "appsec-storage");
	if (!storage || !fs.existsSync(storage)) return;
	for (const entry of fs.readdirSync(storage, { recursive: true, withFileTypes: true })) {
		if (!entry.isFile()) continue;
		const file = path.join(entry.parentPath, entry.name);
		const key = objectKey(path.relative(storage, file));
		await trx("npm_ha.appsec_object").insert({ key, data: sealObject(key, fs.readFileSync(file)) });
	}
}

export function point(name, dir) {
	const temp = base + "/" + randomUUID();
	fs.symlinkSync(dir, temp);
	fs.renameSync(temp, base + "/" + name);
}

export function stage(state) {
	verifyKeys(state.keys);
	const dir = fs.mkdtempSync(base + "/rev-");
	try {
		for (const name of [...directories, ...empty.map((item) => "nginx/" + item)])
			fs.mkdirSync(path.join(dir, name), { recursive: true, mode: 0o700 });
		for (const [name, file] of Object.entries(state.files)) {
			if (!directories.includes(name.split("/")[0]) || path.normalize(name) !== name || name.includes(".."))
				throw new Error("Invalid asset path");
			const dest = path.join(dir, name);
			fs.mkdirSync(path.dirname(dest), { recursive: true, mode: 0o700 });
			if (file.link && validLink(name, file.link)) fs.symlinkSync(file.link, dest);
			else fs.writeFileSync(dest, Buffer.from(file.data, "base64"), { mode: 0o600, flag: "wx" });
		}
		fs.writeFileSync(dir + "/keys.json", JSON.stringify(state.keys), { mode: 0o600 });
		return dir;
	} catch (err) {
		discard(dir);
		throw err;
	}
}

export function discard(dir) {
	if (dir?.startsWith(base + "/rev-")) fs.rmSync(dir, { recursive: true, force: true });
}

// Builds and tests the configuration Nginx will run from this generation. Returns a summary of its protection.
export async function validate(dir, security = defaultSecurity(), { bypass } = {}) {
	// Pin paths used by running workers to this generation, including dynamic ACL lookups.
	fs.rmSync(dir + "/compiled", { recursive: true, force: true });
	fs.cpSync(dir + "/nginx", dir + "/compiled", { recursive: true });
	for (const name of fs.readdirSync(dir + "/compiled", { recursive: true })) {
		if (!name.endsWith(".conf")) continue;
		const file = path.join(dir, "compiled", name);
		let text = fs
			.readFileSync(file, "utf8")
			.replaceAll("/data/nginx/", dir + "/compiled/")
			.replaceAll("/data/access/", dir + "/access/")
			.replaceAll("/data/custom_ssl/", dir + "/custom_ssl/")
			.replaceAll("/etc/letsencrypt/", dir + "/letsencrypt/");
		if (
			/^(proxy_host|dead_host|redirection_host)\//.test(name) &&
			!text.includes("include conf.d/include/letsencrypt-acme-challenge.conf;")
		)
			text = text.replace(/^server \{/m, "server {\n  include conf.d/include/letsencrypt-acme-challenge.conf;");
		if (appsecEnabled && bypassesInspection(text)) throw new Error("Configuration would bypass WAF inspection");
		fs.writeFileSync(file, text, { mode: 0o600 });
	}
	const summary = applySecurity(dir, security, { appsec: appsecEnabled, bypass });
	// After the security settings, so both sets of listeners carry them
	const extra = applyProxyProtocol(dir, proxyProtocolSettings(), {
		fallback: "/etc/nginx/conf.d/default.conf",
		clear: process.env.NPM_REAL_IP_HEADER ? [process.env.NPM_REAL_IP_HEADER] : [],
	});
	fs.rmSync(dir + "/conf.d", { force: true });
	fs.symlinkSync("/etc/nginx/conf.d", dir + "/conf.d");
	const conf = fs.readFileSync("/etc/nginx/nginx.conf", "utf8").replaceAll("/data/nginx/", dir + "/compiled/");
	fs.writeFileSync(
		dir + "/nginx.conf",
		instanceConf(
			conf,
			appsecEnabled,
			{ header: process.env.NPM_REAL_IP_HEADER, proxies: process.env.NPM_TRUSTED_PROXIES },
			dir + "/compiled/security.http",
			extra,
		),
		{ mode: 0o600 },
	);
	await runValidator("/usr/sbin/nginx", ["-t", "-p", "/etc/nginx/", "-c", dir + "/nginx.conf"]);
	return summary;
}

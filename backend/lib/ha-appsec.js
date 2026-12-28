// open-appsec state owned by the management side: bootstrap, import, policy updates and status.
import fs from "node:fs";
import path from "node:path";
import { defaultPolicy, parsePolicy } from "../appsec/policy.js";
import { objectKey, sealObject } from "../appsec/store.js";
import { open, seal } from "./ha-crypto.js";

const sealPolicy = (revision, yaml) => seal("appsec-policy:" + revision, { yaml });

// Runs inside the migration transaction, after initializeState has unlocked the key
export async function initializeAppsec(trx) {
	if (await trx("npm_ha.appsec_policy").first("revision")) return;
	const source = process.env.NPM_HA_IMPORT;
	let yaml = defaultPolicy;
	if (source && fs.existsSync(path.join(source, "local_policy.yaml")))
		yaml = fs.readFileSync(path.join(source, "local_policy.yaml"), "utf8");
	parsePolicy(yaml);
	await trx("npm_ha.appsec_policy").insert({ payload: sealPolicy("1", yaml) });
	// Learning data from an upstream smartsync-shared-files volume (its /db directory)
	const storage = source && path.join(source, "appsec-storage");
	if (!storage || !fs.existsSync(storage)) return;
	for (const entry of fs.readdirSync(storage, { recursive: true, withFileTypes: true })) {
		if (!entry.isFile()) continue;
		const file = path.join(entry.parentPath, entry.name);
		const key = objectKey(path.relative(storage, file));
		await trx("npm_ha.appsec_object").insert({ key, data: sealObject(key, fs.readFileSync(file)) });
	}
}

export async function readPolicy(knex) {
	const row = await knex("npm_ha.appsec_policy").first();
	return { revision: String(row.revision), policy: open("appsec-policy:" + row.revision, row.payload).yaml };
}

// Compare and swap on the revision the administrator was editing
export async function writePolicy(trx, yaml, revision) {
	parsePolicy(yaml);
	const next = (BigInt(revision) + 1n).toString();
	const changed = await trx("npm_ha.appsec_policy")
		.where({ revision })
		.update({ revision: next, payload: sealPolicy(next, yaml), updated_at: trx.fn.now() });
	if (changed !== 1) return null;
	return next;
}

export const heartbeat = (knex, node) =>
	knex("npm_ha.node")
		.insert({ ...node, seen_at: knex.fn.now() })
		.onConflict(["name", "kind"])
		.merge();

export async function nodeStatus(knex) {
	// Containers that were replaced stop reporting. Keep their rows for a day, list recent ones.
	const rows = await knex("npm_ha.node")
		.whereRaw("seen_at > now() - interval '1 hour'")
		.select("*", knex.raw("extract(epoch from now() - seen_at)::int as age"))
		.orderBy(["kind", "name"]);
	return rows.map(({ name, kind, revision, healthy, detail, age }) => ({
		name,
		kind,
		revision: String(revision),
		healthy: healthy && age < 60,
		detail,
		seconds_since_seen: age,
	}));
}

export const forgetNodes = (knex) => knex("npm_ha.node").whereRaw("seen_at < now() - interval '1 day'").delete();

// The administrator's side of the ML model: what was uploaded, which one is wanted and how far each replica is. The
// replicas' own side is in appsec/model-rollout.js. None of this takes the configuration writer lock.
import { Readable } from "node:stream";
import { ArchiveError, archiveLimit, readArchive, unpackedLimit } from "../appsec/model-archive.js";
import { chunkPurpose } from "../appsec/model-rollout.js";
import errs from "./error.js";
import { sealBytes } from "./ha-crypto.js";

const chunkSize = 1024 * 1024;
let uploading = false;

// Model changes take turns among themselves, on a lock of their own
const exclusively = (knex, fn) =>
	knex.transaction(async (trx) => {
		await trx.raw("SET LOCAL lock_timeout = '30s'");
		await trx.raw("SET LOCAL idle_in_transaction_session_timeout = '60s'");
		await trx.raw("SELECT pg_advisory_xact_lock(982401, 2)");
		return fn(trx);
	});

const view = ({ id, sha256, size, version, uploaded_at, validated_at, error }) => ({
	id: Number(id),
	sha256,
	size: Number(size),
	version,
	uploaded_at: uploaded_at.toISOString(),
	validated_at: validated_at?.toISOString() ?? null,
	error,
});

const models = (knex) =>
	knex("npm_ha.model")
		.select("id", "sha256", "size", "version", "uploaded_at", "validated_at", "error")
		.orderBy("id", "desc");

export async function modelStatus(knex) {
	const rollout = await knex("npm_ha.model_rollout").first();
	const list = (await models(knex)).map(view);
	const replicas = await knex("npm_ha.model_replica")
		.whereRaw("seen_at > now() - interval '1 hour'")
		.select("*", knex.raw("extract(epoch from now() - seen_at)::int as age"))
		.orderBy("name");
	const find = (id) => (id === null ? null : Number(id));
	return {
		selected: rollout.selected,
		state: rollout.state,
		error: rollout.error,
		target: find(rollout.target),
		previous: find(rollout.previous),
		models: list,
		replicas: replicas.map((row) => ({
			name: row.name,
			applied: row.applied,
			version: row.version,
			state: row.state,
			detail: row.detail,
			healthy: row.healthy && row.age < 30,
			seconds_since_seen: row.age,
		})),
		limits: { archive: archiveLimit, unpacked: unpackedLimit },
	};
}

async function collect(stream) {
	const chunks = [];
	let size = 0;
	for await (const chunk of stream) {
		size += chunk.length;
		if (size > archiveLimit)
			throw new errs.ValidationError(`The archive is larger than ${archiveLimit / 1048576} MB`);
		chunks.push(chunk);
	}
	return Buffer.concat(chunks, size);
}

// Stores an archive without putting it in force. `audit(trx, meta)` records who did it.
export async function storeModel(knex, stream, { user, audit }) {
	// One at a time: the archive is held in memory while it is checked
	if (uploading) throw new errs.ValidationError("Another model upload is in progress");
	uploading = true;
	try {
		const data = await collect(stream);
		let info;
		try {
			info = await readArchive(Readable.from([data]));
		} catch (err) {
			if (err instanceof ArchiveError) throw new errs.ValidationError(err.message);
			throw err;
		}
		if (/^simple model/i.test(info.version))
			throw new errs.ValidationError("This archive holds the basic model, not the advanced one");
		return await exclusively(knex, async (trx) => {
			const existing = await models(trx).where({ sha256: info.sha256 }).first();
			if (existing) return view(existing);
			// Kept besides the new one: whatever is wanted now and what worked before it
			const { target, previous } = await trx("npm_ha.model_rollout").forUpdate().first();
			const keep = [target, previous].filter((id) => id !== null);
			await trx("npm_ha.model").whereNotIn("id", keep).delete();
			const count = Math.ceil(data.length / chunkSize);
			const [{ id }] = await trx("npm_ha.model")
				.insert({
					sha256: info.sha256,
					size: info.size,
					version: info.version,
					files: JSON.stringify(info.files),
					chunks: count,
					uploaded_by: user,
				})
				.returning("id");
			for (let seq = 0; seq < count; seq++)
				await trx("npm_ha.model_chunk").insert({
					model_id: id,
					seq,
					data: sealBytes(
						chunkPurpose(info.sha256, seq),
						data.subarray(seq * chunkSize, (seq + 1) * chunkSize),
					),
				});
			await audit(trx, "uploaded", { sha256: info.sha256, version: info.version, size: info.size });
			return view(await models(trx).where({ id }).first());
		});
	} finally {
		uploading = false;
	}
}

// Asks every replica to switch to an uploaded model, or with null to the basic one
export async function selectModel(knex, id, { user, audit }) {
	await exclusively(knex, async (trx) => {
		const rollout = await trx("npm_ha.model_rollout")
			.forUpdate()
			.first("*", trx.raw("coalesce(lease_until > now(), false) as switching"));
		if (rollout.switching) throw new errs.ValidationError("A replica is switching models. Try again in a moment.");
		let model = null;
		if (id !== null) {
			model = await trx("npm_ha.model").where({ id }).first("id", "sha256", "version");
			if (!model) throw new errs.ItemNotFoundError("model");
		}
		const current = rollout.target === null ? null : Number(rollout.target);
		if (rollout.selected && current === id && rollout.state === "idle")
			throw new errs.ValidationError("That model is already in force");
		const agents = await trx("npm_ha.model_replica").whereRaw("seen_at > now() - interval '30 seconds'").first();
		if (!agents) throw new errs.ValidationError("No replica with a running security agent");

		// An unfinished change is not something to return to
		const settled = rollout.state !== "rolling";
		await trx("npm_ha.model_rollout").update({
			selected: true,
			target: id,
			previous_selected: settled ? rollout.selected : rollout.previous_selected,
			previous: settled ? rollout.target : rollout.previous,
			state: "rolling",
			error: "",
			requested_by: user,
			generation: trx.raw("generation + 1"),
			holder: null,
			lease_until: null,
		});
		if (model) await trx("npm_ha.model").where({ id }).update({ error: "" });
		await audit(trx, model ? "activated" : "reverted", {
			sha256: model?.sha256 ?? null,
			version: model?.version ?? "Basic",
		});
	});
}

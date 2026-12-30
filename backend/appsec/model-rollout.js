// Replica side of the model rollout: the database transitions. A replica only switches while it holds the lease, so that
// one does at a time, and a failed switch sends the whole cluster back to the model that worked before.
import { Readable } from "node:stream";
import { openBytes, seal } from "../lib/ha-crypto.js";

// A replica that has not reported for this long does not hold up the others
const alive = "seen_at > now() - interval '30 seconds'";

export class IntegrityError extends Error {}

export const chunkPurpose = (sha256, seq) => `model:${sha256}:${seq}`;

export function createRollout({ query, node }) {
	const read = async () => {
		const {
			rows: [row],
		} = await query(
			`SELECT r.generation, r.selected, r.previous_selected, r.state, r.requested_by,
				t.id AS target_id, t.sha256 AS target_sha, t.version AS target_version, t.files AS target_files, t.chunks AS target_chunks,
				p.id AS previous_id, p.sha256 AS previous_sha, p.version AS previous_version, p.files AS previous_files, p.chunks AS previous_chunks
			FROM npm_ha.model_rollout r
			LEFT JOIN npm_ha.model t ON t.id = r.target
			LEFT JOIN npm_ha.model p ON p.id = r.previous`,
		);
		const model = (selected, prefix) => {
			if (!selected) return { key: "native" };
			if (!row[`${prefix}_id`]) return { key: "basic" };
			return {
				key: row[`${prefix}_sha`],
				id: row[`${prefix}_id`],
				sha256: row[`${prefix}_sha`],
				version: row[`${prefix}_version`],
				files: row[`${prefix}_files`],
				chunks: row[`${prefix}_chunks`],
			};
		};
		return {
			generation: String(row.generation),
			state: row.state,
			requestedBy: row.requested_by,
			target: model(row.selected, "target"),
			previous: model(row.previous_selected, "previous"),
		};
	};

	// The archive, decrypted piece by piece. A piece that does not decrypt is corrupt or was tampered with.
	const archive = (model) =>
		Readable.from(
			(async function* () {
				for (let seq = 0; seq < model.chunks; seq++) {
					const {
						rows: [chunk],
					} = await query("SELECT data FROM npm_ha.model_chunk WHERE model_id = $1 AND seq = $2", [
						model.id,
						seq,
					]);
					if (!chunk) throw new IntegrityError("The stored model is incomplete");
					try {
						yield openBytes(chunkPurpose(model.sha256, seq), chunk.data);
					} catch {
						throw new IntegrityError("The stored model failed its integrity check");
					}
				}
			})(),
			{ objectMode: false },
		);

	const report = (value) =>
		query(
			`INSERT INTO npm_ha.model_replica (name, generation, applied, version, state, detail, healthy, seen_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, now())
			ON CONFLICT (name) DO UPDATE SET generation = excluded.generation, applied = excluded.applied,
				version = excluded.version, state = excluded.state, detail = excluded.detail, healthy = excluded.healthy,
				seen_at = now()`,
			[node, value.generation, value.applied, value.version, value.state, value.detail, value.healthy],
		);

	// Takes the turn to switch. Refused while another replica has it, or while switching would take down a replica that
	// is inspecting and another one is not. With none inspecting there is nothing left to protect by waiting.
	const acquire = async (generation, healthy) => {
		const { rowCount } = await query(
			`UPDATE npm_ha.model_rollout SET holder = $1, lease_until = now() + interval '5 minutes'
			WHERE generation = $2 AND (holder IS NULL OR holder = $1 OR lease_until < now())
			AND (
				($3 AND NOT EXISTS (SELECT 1 FROM npm_ha.model_replica WHERE name <> $1 AND ${alive} AND NOT healthy))
				OR NOT EXISTS (SELECT 1 FROM npm_ha.model_replica WHERE name <> $1 AND ${alive} AND healthy)
			)`,
			[node, generation, healthy],
		);
		return rowCount === 1;
	};

	const release = () =>
		query("UPDATE npm_ha.model_rollout SET holder = NULL, lease_until = NULL WHERE holder = $1", [node]);

	// Every replica that is running has the target in force
	const complete = async (generation, key) => {
		const { rowCount } = await query(
			`UPDATE npm_ha.model_rollout SET state = 'idle', error = '', holder = NULL, lease_until = NULL
			WHERE generation = $1 AND state = 'rolling'
			AND NOT EXISTS (SELECT 1 FROM npm_ha.model_replica WHERE ${alive} AND (applied <> $2 OR NOT healthy))`,
			[generation, key],
		);
		if (rowCount === 1)
			await query(
				"UPDATE npm_ha.model SET validated_at = now(), error = '' WHERE id = (SELECT target FROM npm_ha.model_rollout)",
			);
	};

	// Sends the cluster back to the previous model. Does nothing if the rollout has moved on.
	const rollback = async (generation, reason) => {
		const detail = `${node}: ${reason}`.slice(0, 500);
		const {
			rows: [failed],
		} = await query(
			`WITH old AS (SELECT target, requested_by FROM npm_ha.model_rollout WHERE generation = $1 AND state = 'rolling' FOR UPDATE),
			done AS (
				UPDATE npm_ha.model_rollout r SET target = r.previous, selected = r.previous_selected, state = 'rolled_back',
					error = $2, generation = r.generation + 1,
					-- Another replica may be switching right now, and keeps its turn until it is done
					holder = nullif(r.holder, $3), lease_until = CASE WHEN r.holder = $3 THEN NULL ELSE r.lease_until END
				FROM old WHERE r.generation = $1 RETURNING old.target, old.requested_by
			),
			marked AS (UPDATE npm_ha.model m SET error = $2 FROM done WHERE m.id = done.target)
			SELECT done.requested_by, m.sha256, m.version FROM done LEFT JOIN npm_ha.model m ON m.id = done.target`,
			[generation, detail, node],
		);
		if (!failed) return false;
		const meta = {
			name: "Machine learning model",
			sha256: failed.sha256 ?? null,
			version: failed.version ?? "Basic",
			reason: detail,
		};
		await query(
			`INSERT INTO audit_log (created_on, modified_on, user_id, object_type, object_id, action, meta)
			VALUES (now(), now(), $1, 'security-model', 0, 'rolled-back', $2)`,
			[failed.requested_by, JSON.stringify({ encrypted: seal("audit_log.meta", meta) })],
		);
		return true;
	};

	const forget = () => query("DELETE FROM npm_ha.model_replica WHERE seen_at < now() - interval '1 day'");

	return { read, archive, report, acquire, release, complete, rollback, forget };
}

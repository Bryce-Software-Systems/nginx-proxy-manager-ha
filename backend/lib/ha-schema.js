import { readdirSync } from "node:fs";
import db from "../db.js";
import { bootstrap } from "../setup.js";
import { initializeAppsec } from "./ha-appsec.js";
import { initializeState } from "./ha-files.js";

const upstream = { directory: "migrations", tableName: "migrations" };
const foundation = { directory: "ha-migrations", schemaName: "npm_ha", tableName: "history" };
const version = 3;
const filenames = ({ directory }) =>
	readdirSync(new URL(`../${directory}/`, import.meta.url))
		.filter((name) => name.endsWith(".js"))
		.sort();
const expected = new Map();

export class SchemaError extends Error {}

async function checkHistory(trx, config) {
	if (!expected.has(config)) expected.set(config, filenames(config));
	const names = await trx(config.tableName)
		.withSchema(config.schemaName ?? "public")
		.orderBy("name")
		.pluck("name");
	if (names.join(",") !== expected.get(config).join(","))
		throw new SchemaError("Incompatible migration history. Check release and run the matching migration job.");
}

export async function verifySchema(trx) {
	const {
		rows: [status],
	} = await trx.raw("select pg_is_in_recovery() or current_setting('transaction_read_only')::boolean as standby");
	if (status.standby) throw new SchemaError("PostgreSQL writer required");
	await checkHistory(trx, upstream);
	await checkHistory(trx, foundation);
	const row = await trx("npm_ha.cluster").first();
	if (!row || row.schema_version !== version || row.minimum_reader > version || row.maximum_reader < version)
		throw new SchemaError("Incompatible HA schema. Check application version.");
	return row.cluster_id;
}

export const checkWriter = () =>
	db().transaction(async (trx) => {
		const identity = await verifySchema(trx);
		const {
			rows: [role],
		} = await trx.raw(`select has_schema_privilege('public','create')
 or has_schema_privilege('npm_ha','create')
 or has_table_privilege('npm_ha.cluster','update') as privileged`);
		if (role.privileged)
			throw new SchemaError("Use a restricted HA runtime role without schema creation or cluster update rights.");
		return identity;
	});

export async function migrateCluster() {
	return db().transaction(async (trx) => {
		await trx.raw("SET LOCAL lock_timeout = '10s'");
		await trx.raw("SET LOCAL statement_timeout = '60s'");
		// Held through bootstrap and released on commit, rollback or disconnect.
		await trx.raw("SELECT pg_advisory_xact_lock(982401, 1)");
		if (await trx.schema.hasTable("setting")) {
			const applied = await trx("migrations")
				.where({ name: "20211108145214_regenerate_default_host.js" })
				.first();
			if (!applied)
				throw new SchemaError("Upgrade the historical Nginx migration in an isolated standalone copy first.");
		}
		await trx.migrate.latest(upstream);
		await trx.raw("CREATE SCHEMA IF NOT EXISTS npm_ha");
		await trx.migrate.latest(foundation);
		const identity = await verifySchema(trx);
		await initializeState(trx, identity);
		await initializeAppsec(trx);
		await bootstrap(trx);
		return identity;
	});
}

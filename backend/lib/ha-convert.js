import fs from "node:fs";
import path from "node:path";
import knex from "knex";

const skipped = new Set(["migrations", "migrations_lock"]);

// Copies the rows of a SQLite installation (database.sqlite in the import directory) into the upstream tables of the
// empty PostgreSQL database, inside the initialization transaction. Columns that only a fork added are left behind.
export async function convertSqlite(trx, source) {
	const filename = path.join(source, "database.sqlite");
	if (!fs.existsSync(filename)) return false;
	for (const table of ["user", "proxy_host", "certificate"]) {
		if (await trx(table).first()) throw new Error("Refusing to import SQLite into a database that has data");
	}
	const sqlite = knex({ client: "better-sqlite3", connection: { filename }, useNullAsDefault: true });
	try {
		const { rows: tables } = await trx.raw(
			"SELECT table_name FROM information_schema.tables WHERE table_schema = 'public' AND table_type = 'BASE TABLE'",
		);
		for (const { table_name: table } of tables) {
			if (skipped.has(table) || !(await sqlite.schema.hasTable(table))) continue;
			const columns = await trx(table).columnInfo();
			const rows = (await sqlite(table).select()).map((row) => convertRow(row, columns));
			await trx(table).delete();
			if (rows.length) await trx.batchInsert(table, rows, 100);
			if (columns.id?.type === "integer") {
				await trx.raw("SELECT setval(pg_get_serial_sequence(?, 'id'), COALESCE((SELECT max(id) FROM ??), 1))", [
					`public."${table}"`,
					table,
				]);
			}
		}
	} finally {
		await sqlite.destroy();
	}
	return true;
}

export function convertRow(row, columns) {
	return Object.fromEntries(
		Object.entries(row)
			.filter(([name]) => columns[name])
			.map(([name, value]) => {
				// SQLite may hold a date as milliseconds since the epoch
				const date = typeof value === "number" && columns[name].type.startsWith("timestamp");
				return [name, date ? new Date(value) : value];
			}),
	);
}

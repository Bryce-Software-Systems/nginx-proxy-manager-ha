// Per-host security settings moved into the encrypted configuration snapshot, so the separate policy table goes.
const up = async (knex) => {
	await knex.transaction(async (trx) => {
		await trx.schema.withSchema("npm_ha").dropTable("appsec_policy");
		await trx.schema.withSchema("npm_ha").createTable("security_event", (table) => {
			table.bigIncrements("id");
			table.timestamp("time", { useTz: true }).notNullable();
			table.text("node").notNullable();
			table.text("host").notNullable();
			table.text("action").notNullable();
			table.text("incident").notNullable();
			table.text("severity").notNullable();
			table.text("source_ip").notNullable();
			table.text("method").notNullable();
			table.text("path").notNullable();
			table.text("matched").notNullable();
			table.integer("count").notNullable();
			table.index(["time"]);
			table.index(["host", "time"]);
		});
		await trx.raw("UPDATE npm_ha.cluster SET schema_version=4, minimum_reader=4, maximum_reader=4");
	});
};

const down = () => {
	throw new Error("Restore the database backup taken before this migration");
};

export const config = { transaction: false };
export { down, up };

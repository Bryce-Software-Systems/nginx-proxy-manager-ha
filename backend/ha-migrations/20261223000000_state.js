export async function up(trx) {
	await trx.raw(`
		CREATE TABLE npm_ha.state (
			singleton boolean PRIMARY KEY DEFAULT true CHECK(singleton),
			revision bigint NOT NULL DEFAULT 1 CHECK (revision > 0),
			payload text NOT NULL,
			renew_after timestamptz NOT NULL DEFAULT now()
		);
		CREATE TABLE npm_ha.acme (
			singleton boolean PRIMARY KEY DEFAULT true CHECK(singleton),
			operation uuid NOT NULL,
			started_at timestamptz NOT NULL DEFAULT now()
		);
		CREATE TABLE npm_ha.challenge (
			token text PRIMARY KEY,
			domain text NOT NULL,
			proof text NOT NULL,
			operation uuid NOT NULL,
			expires_at timestamptz NOT NULL DEFAULT now() + interval '15 minutes'
		);
		ALTER TABLE public.access_list_auth ALTER COLUMN password TYPE text;
		UPDATE npm_ha.cluster SET schema_version=2, minimum_reader=2, maximum_reader=2
	`);
}
export async function down() {
	throw new Error("Restore a verified backup to roll back encrypted HA state");
}

export async function up(trx) {
	await trx.raw(`
		CREATE TABLE npm_ha.appsec_policy (
			singleton boolean PRIMARY KEY DEFAULT true CHECK(singleton),
			revision bigint NOT NULL DEFAULT 1 CHECK (revision > 0),
			payload text NOT NULL,
			updated_at timestamptz NOT NULL DEFAULT now()
		);
		-- open-appsec learning state. Keys mirror the upstream shared storage service.
		CREATE TABLE npm_ha.appsec_object (
			key text COLLATE "C" PRIMARY KEY,
			data text NOT NULL,
			modified timestamptz NOT NULL DEFAULT now()
		);
		-- Disposable status heartbeats, one row per running container
		CREATE TABLE npm_ha.node (
			name text NOT NULL,
			kind text NOT NULL CHECK (kind IN ('npm', 'appsec')),
			revision bigint NOT NULL,
			healthy boolean NOT NULL,
			detail text NOT NULL DEFAULT '',
			seen_at timestamptz NOT NULL DEFAULT now(),
			PRIMARY KEY (name, kind)
		);
		UPDATE npm_ha.cluster SET schema_version=3, minimum_reader=3, maximum_reader=3
	`);
}
export async function down() {
	throw new Error("Restore a verified backup to roll back HA state");
}

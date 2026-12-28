import assert from "node:assert/strict";
import { existsSync, writeFileSync } from "node:fs";
import { after, test } from "node:test";
import { setTimeout as wait } from "node:timers/promises";
import db from "../db.js";
import { checkWriter, verifySchema } from "../lib/ha-schema.js";
import Setting from "../models/setting.js";
import User from "../models/user.js";

const sql = db();
after(() => sql.destroy());
const mode = process.argv[2];

const errors = {
	missing: { code: "42P01" },
	incompatible: /Incompatible HA schema/,
	privileged: /restricted HA runtime role/,
	untrusted: { code: "DEPTH_ZERO_SELF_SIGNED_CERT" },
	mismatch: { code: "ERR_TLS_CERT_ALTNAME_INVALID" },
};
if (Object.hasOwn(errors, mode)) {
	test(`startup gate rejects ${mode}`, async () => {
		await assert.rejects(checkWriter(), errors[mode]);
	});
} else if (mode === "reconnect") {
	test("same pool fails closed and recovers", { timeout: 120000 }, async () => {
		const id = await checkWriter();
		await assert.rejects(
			sql.transaction(async (trx) => {
				await verifySchema(trx);
				writeFileSync("/tmp/connected", "");
				await trx.raw("select pg_sleep(90)");
			}),
		);
		writeFileSync("/tmp/interrupted", "");
		for (let retry = 0; retry < 200; retry++) {
			if (existsSync("/tmp/restored")) {
				const next = await checkWriter().catch(() => null);
				if (next) {
					assert.equal(next, id);
					return;
				}
			}
			await wait(250);
		}
		assert.fail("no recovery");
	});
} else {
	test("concurrent writer checks return a single initialized cluster", async () => {
		const identities = await Promise.all(Array.from({ length: 3 }, () => checkWriter()));
		assert.equal(new Set(identities).size, 1);
		assert.match(identities[0], /^[a-f0-9-]{36}$/);
		for (const table of ["npm_ha.cluster", "user", "user_permission", "auth", "setting"])
			assert.equal((await sql(table)).length, 1, table);
	});
	test("runtime cannot create tables or modify cluster", async () => {
		await assert.rejects(sql.raw("create table public.forbidden(id int)"), { code: "42501" });
		await assert.rejects(sql("npm_ha.cluster").update({ schema_version: 1 }), { code: "42501" });
	});
	test("read-only transaction is rejected", async () => {
		await assert.rejects(
			sql.transaction(async (trx) => {
				await trx.raw("set transaction read only");
				await verifySchema(trx);
			}),
			/writer required/,
		);
	});
	test("model return values, flags, timestamps, JSONB and rollback", async () => {
		const original = await User.query().first();
		assert.equal(original.is_deleted, false);
		assert.ok(Number.isFinite(Date.parse(original.created_on)));
		await assert.rejects(
			sql.transaction(async (trx) => {
				const user = await User.query(trx).insertAndFetch({
					name: "probe",
					nickname: "test",
					email: "probe@example.invalid",
					avatar: "",
					is_disabled: true,
					roles: ["admin"],
				});
				assert.ok(user.id > original.id);
				assert.equal(user.is_disabled, true);
				assert.equal(
					(await User.query(trx).patchAndFetchById(user.id, { is_disabled: false })).is_disabled,
					false,
				);
				assert.equal((await trx("user").whereRaw("roles::jsonb @> ?::jsonb", ['["admin"]'])).length, 2);
				assert.equal(await User.query(trx).deleteById(user.id), 1);
				await Setting.query(trx).patchAndFetchById("default-site", { value: "temporary" });
				throw new Error("rollback probe");
			}),
			/rollback probe/,
		);
		assert.notEqual((await Setting.query().first()).value, "temporary");
		await assert.rejects(sql("setting").insert(await sql("setting").first()), { code: "23505" });
	});
	test("pool exhaustion is bounded and releases connections", async () => {
		const held = await Promise.all(Array.from({ length: sql.client.config.pool.max }, () => sql.transaction()));
		try {
			await assert.rejects(checkWriter(), /Timeout acquiring/);
		} finally {
			await Promise.all(held.map((t) => t.rollback()));
		}
		await checkWriter();
	});
}

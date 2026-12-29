// Run manually against an isolated, migrated HA database as its restricted runtime role.
// All external CA and Nginx effects are mocked; uses the actual proxy-host/certificate
// models, access-list graph queries, PostgreSQL transactions and durable reservations.
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { after, test } from "node:test";
import { setTimeout as wait } from "node:timers/promises";
import db, { transactionScope } from "../db.js";
import internalCertificate from "../internal/certificate.js";
import internalNginx from "../internal/nginx.js";
import internalProxyHost from "../internal/proxy-host.js";
import { unlock } from "../lib/ha-crypto.js";
import { withCertificateOrder } from "../lib/ha-runtime.js";
import { checkWriter } from "../lib/ha-schema.js";
import utils from "../lib/utils.js";
import { configureMutation, mutationWatchdog } from "../lib/ha-transaction.js";
import User from "../models/user.js";

const pool = db();
after(() => pool.destroy());

async function mutation(fn) {
	const watchdog = mutationWatchdog((phase) => assert.fail(`Unexpected timeout: ${phase}`));
	try {
		return await pool.transaction(async (trx) => {
			await configureMutation(trx, watchdog);
			await trx.raw("SELECT pg_advisory_xact_lock(982401, 1)");
			const scope = { pool, trx, watchdog };
			const value = await transactionScope.run(scope, fn);
			if (scope.operation) {
				await trx("npm_ha.challenge").where({ operation: scope.operation }).delete();
				assert.equal(await trx("npm_ha.acme").where({ operation: scope.operation }).delete(), 1);
			}
			return value;
		});
	} finally {
		watchdog.clear();
	}
}

async function lockIsFree() {
	const result = await pool.transaction((trx) => trx.raw("select pg_try_advisory_xact_lock(982401, 1) as free"));
	assert.equal(result.rows[0].free, true);
}

test("quick DNS certificate and proxy-host creation commits without overlapping queries", {
	timeout: 30000,
}, async (t) => {
	unlock(await checkWriter());
	const owner = await User.query().first();
	const access = { can: async () => ({ permission_visibility: "all" }), token: { getUserId: () => owner.id } };
	const hostname = `test-${randomUUID()}.invalid`;
	t.mock.method(internalNginx, "reload", async () => {});
	t.mock.method(internalNginx, "bulkDeleteConfigs", async () => {});
	t.mock.method(internalNginx, "bulkGenerateConfigs", async () => {});
	t.mock.method(internalNginx, "configure", async () => ({}));
	t.mock.method(internalCertificate, "requestLetsEncryptSslWithDnsChallenge", async () =>
		withCertificateOrder(async (operation) => {
			// A second connection can see the reservation while the certificate transaction is still open.
			assert.ok(await pool("npm_ha.acme").where({ operation }).first());
			const result = await pool.raw("select pg_try_advisory_xact_lock(982401, 1) as free");
			assert.equal(result.rows[0].free, false);
		}),
	);
	t.mock.method(internalCertificate, "getCertificateInfoFromFile", async () => ({
		dates: { to: Math.floor(Date.now() / 1000) + 86400 },
	}));

	const row = await mutation(() =>
		internalProxyHost.create(access, {
			domain_names: [hostname],
			forward_host: "127.0.0.1",
			forward_port: 81,
			forward_scheme: "http",
			certificate_id: "new",
			ssl_forced: true,
			access_list_id: 0,
			meta: { dns_challenge: true, dns_provider: "cloudflare", dns_provider_credentials: "synthetic" },
		}),
	);
	assert.ok(row.certificate_id > 0);
	const certificate = await pool("certificate").where({ id: row.certificate_id }).first();
	assert.ok(certificate.meta.encrypted.startsWith("v1:"));
	assert.equal(await pool("npm_ha.acme").first(), undefined);
	await lockIsFree();
});

test("existing-certificate proxy-host creation defers legacy nginx tests to the HA generation validator", {
	timeout: 30000,
}, async (t) => {
	unlock(await checkWriter());
	const owner = await User.query().first();
	const certificate = await pool("certificate").first();
	assert.ok(certificate, "the preceding quick certificate test created a certificate");
	const access = { can: async () => ({ permission_visibility: "all" }), token: { getUserId: () => owner.id } };
	const legacy = t.mock.method(utils, "execFile", async () => {
		throw new Error("Legacy nginx -t or reload must not execute during an HA mutation");
	});
	// Stub filesystem writes only: exercise the actual configure(), test(),
	// reload() and metadata update path used by proxy-host creation.
	t.mock.method(internalNginx, "deleteConfig", async () => {});
	const generate = t.mock.method(internalNginx, "generateConfig", async () => {});
	const row = await mutation(() =>
		internalProxyHost.create(access, {
			domain_names: [`existing-${randomUUID()}.invalid`],
			forward_host: "127.0.0.1",
			forward_port: 81,
			forward_scheme: "http",
			certificate_id: certificate.id,
			ssl_forced: true,
			access_list_id: 0,
		}),
	);
	assert.equal(row.certificate_id, certificate.id);
	assert.equal(generate.mock.callCount(), 1);
	assert.equal(legacy.mock.callCount(), 0);
	await lockIsFree();
	await assert.rejects(internalNginx.test(), /outside HA mutation/);
});

test("after an external CA succeeds but local work fails, rollback releases the lock and preserves the reservation", async () => {
	let operation;
	await assert.rejects(
		mutation(async () => {
			await withCertificateOrder(async (id) => {
				operation = id;
			});
			throw new Error("simulated post-issuance failure");
		}),
		/simulated post-issuance failure/,
	);
	assert.ok(await pool("npm_ha.acme").where({ operation }).first());
	await lockIsFree();
	await assert.rejects(
		mutation(() => withCertificateOrder(async () => assert.fail("unresolved order must prevent a new CA call"))),
		/earlier certificate operation is unresolved/,
	);
	// Reconcile the simulated reservation in this isolated test only.
	await pool("npm_ha.acme").where({ operation }).delete();
	await lockIsFree();
});

test("three concurrent writer sessions serialize configuration work", { timeout: 10000 }, async () => {
	let active = 0;
	let finished = 0;
	await Promise.all(
		Array.from({ length: 3 }, () =>
			mutation(async () => {
				assert.equal(active++, 0);
				const trx = transactionScope.getStore().trx;
				await trx.raw("select pg_sleep(0.05)");
				finished++;
				active--;
			}),
		),
	);
	assert.equal(finished, 3);
	await lockIsFree();
});

test("PostgreSQL releases the writer lock if a client stalls in a transaction", { timeout: 5000 }, async () => {
	await assert.rejects(
		pool.transaction(async (trx) => {
			await trx.raw("SET LOCAL idle_in_transaction_session_timeout = '100ms'");
			await trx.raw("SELECT pg_advisory_xact_lock(982401, 1)");
			await wait(300);
			await trx.raw("SELECT 1");
		}),
	);
	await lockIsFree();
	await checkWriter();
});

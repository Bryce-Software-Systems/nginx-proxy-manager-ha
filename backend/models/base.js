import { Model as Objection } from "objection";
import { transactionScope } from "../db.js";
import { haEnabled } from "../lib/ha.js";
import { protect } from "../lib/ha-crypto.js";

class ClusterModel extends Objection {
	static knex(...args) {
		if (!args.length && transactionScope.getStore()) return transactionScope.getStore().trx;
		return super.knex(...args);
	}

	// Objection's eager graph fetches normally start several related queries
	// concurrently. With a transaction they share one PostgreSQL connection.
	static getConcurrency(knex) {
		// biome-ignore lint/complexity/noThisInStatic: retain the inherited method's subclass receiver.
		return knex?.isTransaction || transactionScope.getStore() ? 1 : super.getConcurrency(knex);
	}

	$parseDatabaseJson(json, options) {
		return protect(this.constructor.tableName, super.$parseDatabaseJson(json, options), true);
	}

	$formatDatabaseJson(json) {
		return super.$formatDatabaseJson(protect(this.constructor.tableName, { ...json }));
	}
}

export const Model = haEnabled ? ClusterModel : Objection;

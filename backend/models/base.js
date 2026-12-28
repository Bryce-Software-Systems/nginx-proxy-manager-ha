import { Model as Objection } from "objection";
import { transactionScope } from "../db.js";
import { haEnabled } from "../lib/ha.js";
import { protect } from "../lib/ha-crypto.js";

class ClusterModel extends Objection {
	static knex(...args) {
		if (!args.length && transactionScope.getStore()) return transactionScope.getStore().trx;
		return super.knex(...args);
	}

	$parseDatabaseJson(json, options) {
		return protect(this.constructor.tableName, super.$parseDatabaseJson(json, options), true);
	}

	$formatDatabaseJson(json) {
		return super.$formatDatabaseJson(protect(this.constructor.tableName, { ...json }));
	}
}

export const Model = haEnabled ? ClusterModel : Objection;

import db from "../db.js";
import { haEnabled } from "../lib/ha.js";

const { CERTBOT_TOKEN: token, CERTBOT_VALIDATION: proof, NPM_HA_OPERATION: operation } = process.env;
const domain = (process.env.CERTBOT_IDENTIFIER || process.env.CERTBOT_DOMAIN || "").toLowerCase();
if (!haEnabled || !operation || !domain || !/^[\w-]{20,256}$/.test(token)) throw new Error("Invalid ACME proof");
try {
	await db().transaction(async (trx) => {
		if (!(await trx("npm_ha.acme").where({ operation }).first())) throw new Error("Expired ACME operation");
		if (process.argv[2] === "cleanup") await trx("npm_ha.challenge").where({ operation, token }).delete();
		else {
			if (!proof?.startsWith(token + ".") || !/^[\w.-]{20,512}$/.test(proof)) throw new Error("Invalid proof");
			await trx("npm_ha.challenge").insert({ operation, token, domain, proof });
		}
	});
} catch {
	console.error("ACME challenge registration failed");
	process.exitCode = 1;
} finally {
	await db().destroy();
}

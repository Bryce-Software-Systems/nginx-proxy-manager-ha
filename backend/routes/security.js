import express from "express";
import internalSecurity from "../internal/security.js";
import jwtdecode from "../lib/express/jwt-decode.js";
import apiValidator from "../lib/validator/api.js";
import validator from "../lib/validator/index.js";
import { debug, express as logger } from "../logger.js";
import { getValidationSchema } from "../schema/index.js";

const router = express.Router({
	caseSensitive: true,
	strict: true,
	mergeParams: true,
});

const handle = (fn) => async (req, res, next) => {
	try {
		res.status(200).send(await fn(req, res.locals.access));
	} catch (err) {
		debug(logger, `${req.method.toUpperCase()} ${req.path}: ${err}`);
		next(err);
	}
};

const route = (path) =>
	router
		.route(path)
		.options((_, res) => {
			res.sendStatus(204);
		})
		.all(jwtdecode());

const hostId = async (req) =>
	(
		await validator(
			{
				required: ["host_id"],
				additionalProperties: false,
				properties: { host_id: { type: "integer", minimum: 1 } },
			},
			{ host_id: Number(req.params.host_id) },
		)
	).host_id;

/**
 * /api/security
 */
route("/")
	.get(handle((_, access) => internalSecurity.get(access)))
	.put(
		handle(async (req, access) =>
			internalSecurity.update(access, await apiValidator(getValidationSchema("/security", "put"), req.body)),
		),
	);

route("/apply").post(
	handle(async (req, access) =>
		internalSecurity.applyGlobal(
			access,
			(await apiValidator(getValidationSchema("/security/apply", "post"), req.body)).hosts,
		),
	),
);

route("/model").get(handle((_, access) => internalSecurity.getModel(access)));

// The archive is the request body itself, so that it is read only once the administrator is known
route("/model/upload").put(handle((req, access) => internalSecurity.uploadModel(access, req)));

route("/model/activate").post(
	handle(async (req, access) =>
		internalSecurity.activateModel(
			access,
			(await apiValidator(getValidationSchema("/security/model/activate", "post"), req.body)).id,
		),
	),
);

route("/status").get(handle((_, access) => internalSecurity.status(access)));

route("/statistics").get(
	handle(async (req, access) => {
		const { window = "24h" } = await validator(
			{
				additionalProperties: false,
				properties: { window: { type: "string", enum: ["24h", "7d", "30d"] } },
			},
			{ ...req.query },
		);
		return internalSecurity.statistics(access, window);
	}),
);

route("/events").get(
	handle(async (req, access) => {
		const filter = await validator(
			{
				additionalProperties: false,
				properties: {
					host: { type: "string", maxLength: 253 },
					action: { type: "string", maxLength: 20 },
					limit: { type: "integer", minimum: 1, maximum: 500 },
				},
			},
			{ ...req.query, ...(req.query.limit ? { limit: Number(req.query.limit) } : {}) },
		);
		return internalSecurity.events(access, filter);
	}),
);

route("/hosts/:host_id")
	.get(handle(async (req, access) => internalSecurity.getHost(access, await hostId(req))))
	.put(
		handle(async (req, access) =>
			internalSecurity.updateHost(
				access,
				await hostId(req),
				await apiValidator(getValidationSchema("/security/hosts/{hostID}", "put"), req.body),
			),
		),
	);

export default router;

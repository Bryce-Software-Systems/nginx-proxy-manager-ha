import cn from "classnames";
import { Field, useFormikContext } from "formik";
import type { ReactNode } from "react";
import { Alert } from "react-bootstrap";
import type { HostSecurity, SecurityException, SecurityGlobal } from "src/api/backend";
import { useSecurityStatus } from "src/hooks";
import { intl, T } from "src/locale";
import { failureLabel, type HostConfiguration, hostConfiguration, withConfiguration } from "src/modules/Security";

const exceptionTypes = ["url", "parameter", "source_ip"] as const;

function Toggle({ name, label, help }: { name: string; label: string; help?: string }) {
	const id = name.replace(/\./g, "-");
	return (
		<label className="row mb-3" htmlFor={id}>
			<span className="col">
				<T id={label} />
				{help ? (
					<span className="d-block text-secondary small">
						<T id={help} />
					</span>
				) : null}
			</span>
			<span className="col-auto">
				<Field name={name} type="checkbox">
					{({ field }: any) => (
						<span className="form-check form-check-single form-switch">
							<input
								{...field}
								id={id}
								type="checkbox"
								className={cn("form-check-input", { "bg-lime": field.checked })}
							/>
						</span>
					)}
				</Field>
			</span>
		</label>
	);
}

function Row({ name, label, children }: { name: string; label: string; children: ReactNode }) {
	return (
		<div className="mb-3">
			<label className="form-label" htmlFor={name.replace(/\./g, "-")}>
				<T id={label} />
			</label>
			{children}
		</div>
	);
}

function Select({ name, label, options }: { name: string; label: string; options: [string, string][] }) {
	return (
		<Row name={name} label={label}>
			<Field as="select" className="form-select" id={name.replace(/\./g, "-")} name={name}>
				{options.map(([value, text]) => (
					<option key={value} value={value}>
						{text}
					</option>
				))}
			</Field>
		</Row>
	);
}

function Input({ name, label, type = "number", rows }: { name: string; label: string; type?: string; rows?: number }) {
	return (
		<Row name={name} label={label}>
			<Field
				as={rows ? "textarea" : "input"}
				className="form-control font-monospace"
				id={name.replace(/\./g, "-")}
				name={name}
				{...(rows ? { rows } : { type, min: 0 })}
			/>
		</Row>
	);
}

function Exceptions() {
	const { values, setFieldValue } = useFormikContext<any>();
	const items: SecurityException[] = values.security.waf.exceptions;
	const set = (next: SecurityException[]) => setFieldValue("security.waf.exceptions", next);

	return (
		<div className="mb-3">
			<span className="form-label">
				<T id="security.exceptions" />
			</span>
			{items.map((_, index) => (
				<div className="input-group mb-2" key={index}>
					<Field
						as="select"
						className="form-select flex-grow-0 w-auto"
						name={`security.waf.exceptions.${index}.type`}
						aria-label={intl.formatMessage({ id: "security.exceptions" })}
					>
						{exceptionTypes.map((type) => (
							<option key={type} value={type}>
								{intl.formatMessage({ id: `security.exception.${type}` })}
							</option>
						))}
					</Field>
					<Field
						className="form-control font-monospace"
						name={`security.waf.exceptions.${index}.value`}
						aria-label={intl.formatMessage({ id: "security.exception.value" })}
						required
					/>
					<button type="button" className="btn" onClick={() => set(items.filter((_, i) => i !== index))}>
						<T id="security.remove" />
					</button>
				</div>
			))}
			<div>
				<button
					type="button"
					className="btn btn-sm"
					onClick={() => set([...items, { type: "url", value: "" }])}
				>
					<T id="security.exception.add" />
				</button>
			</div>
		</div>
	);
}

interface Props {
	global: SecurityGlobal;
	current?: HostSecurity | null;
	hostId: number | "new";
}

export function SecurityFields({ global, current, hostId }: Props) {
	const { values, setFieldValue } = useFormikContext<any>();
	const { waf } = values.security;
	const configuration = hostConfiguration(waf);
	const status = useSecurityStatus(!!current);
	// What the replicas report as applied, which can lag behind what is saved
	const deployment = status.data?.hosts.find((host) => host.id === hostId)?.deployment;
	const policies = { ...global.builtin, ...global.policies };

	return (
		<>
			{global.appsec ? (
				<>
					<Row name="security.configuration" label="security.waf">
						<select
							id="security-configuration"
							className="form-select"
							value={configuration}
							onChange={(event) =>
								setFieldValue(
									"security.waf",
									withConfiguration(
										waf,
										event.target.value as HostConfiguration,
										global.defaults.policy,
									),
								)
							}
						>
							{(["inherit", "custom", "disabled"] as const).map((value) => (
								<option key={value} value={value}>
									{intl.formatMessage({ id: `security.configuration.${value}` })}
								</option>
							))}
						</select>
						<div className="form-text">
							<T id="security.waf.help" />
						</div>
					</Row>
					{configuration !== "disabled" ? (
						<>
							{configuration === "inherit" ? (
								<Alert variant="info">
									<T
										id="security.configuration.follows"
										data={{ name: policies[global.defaults.policy]?.name }}
									/>
								</Alert>
							) : (
								<>
									<Select
										name="security.waf.policy"
										label="security.policy"
										options={[
											// Only a host that changed just the mode has no policy of its own
											...(waf.policy
												? []
												: [
														[
															"",
															intl.formatMessage(
																{ id: "security.policy.default" },
																{ name: policies[global.defaults.policy]?.name },
															),
														] as [string, string],
													]),
											...Object.entries(policies).map(
												([id, policy]) => [id, policy.name] as [string, string],
											),
										]}
									/>
									<Select
										name="security.waf.mode"
										label="security.mode"
										options={["policy", "prevent", "detect"].map((mode) => [
											mode,
											intl.formatMessage({ id: `security.mode.${mode}` }),
										])}
									/>
								</>
							)}
							<Row name="security.waf.failOpen" label="security.failure">
								<select
									id="security-waf-failOpen"
									className="form-select"
									value={String(waf.failOpen)}
									onChange={(event) =>
										setFieldValue(
											"security.waf.failOpen",
											{ true: true, false: false, null: null }[event.target.value],
										)
									}
								>
									<option value="null">
										{intl.formatMessage(
											{ id: "security.failure.inherit" },
											{
												name: intl.formatMessage({
													id: failureLabel(global.defaults.failOpen),
												}),
											},
										)}
									</option>
									{[true, false].map((value) => (
										<option key={String(value)} value={String(value)}>
											{intl.formatMessage({ id: failureLabel(value) })}
										</option>
									))}
								</select>
							</Row>
							{(waf.failOpen ?? global.defaults.failOpen) ? (
								<Alert variant="warning">
									<T id="security.fail-open.warning" />
								</Alert>
							) : null}
							<Exceptions />
						</>
					) : null}
				</>
			) : (
				<Alert variant="info">
					<T id="security.waf.unavailable" />
				</Alert>
			)}
			{deployment ? (
				<Alert variant={deployment.pending.length ? "warning" : "success"}>
					<T
						id={deployment.pending.length ? "security.deployment.pending" : "security.deployment.active"}
						data={{
							active: deployment.active,
							total: deployment.replicas,
							names: deployment.pending.join(", "),
						}}
					/>
				</Alert>
			) : null}
			<details>
				<summary className="mb-3">
					<T id="security.advanced" />
				</summary>
				<div className="row">
					<div className="col-6">
						<Input name="security.rateLimit.requestsPerSecond" label="security.rate-limit" />
					</div>
					<div className="col-6">
						<Input name="security.rateLimit.burst" label="security.rate-burst" />
					</div>
					<div className="col-6">
						<Input name="security.connectionLimit" label="security.connection-limit" />
					</div>
					<div className="col-6">
						<Input name="security.maxBodyMb" label="security.max-body" />
					</div>
				</div>
				<Input name="security.ipAllow" label="security.ip-allow" rows={2} />
				<Input name="security.ipDeny" label="security.ip-deny" rows={2} />
				<Toggle name="security.headers.contentTypeOptions" label="security.nosniff" />
				<Select
					name="security.headers.frameOptions"
					label="security.frame-options"
					options={[
						["", intl.formatMessage({ id: "security.unchanged" })],
						["DENY", "DENY"],
						["SAMEORIGIN", "SAMEORIGIN"],
					]}
				/>
				<Select
					name="security.headers.referrerPolicy"
					label="security.referrer-policy"
					options={[
						["", intl.formatMessage({ id: "security.unchanged" })],
						...["no-referrer", "same-origin", "strict-origin", "strict-origin-when-cross-origin"].map(
							(value) => [value, value] as [string, string],
						),
					]}
				/>
				<Toggle name="security.verifyBackendTls" label="security.verify-backend" />
				<Input name="security.clientCa" label="security.client-ca" rows={3} />
				<div className="text-secondary small mt-2">
					<T id="security.zero-unlimited" />
				</div>
			</details>
		</>
	);
}

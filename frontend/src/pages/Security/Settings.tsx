import { Field, Form, Formik } from "formik";
import { type ReactNode, useState } from "react";
import { Alert } from "react-bootstrap";
import Modal from "react-bootstrap/Modal";
import type { SecurityGlobal, SecurityPolicy, SecurityStatus } from "src/api/backend";
import { Button } from "src/components";
import { useSetSecurity } from "src/hooks";
import { intl, T } from "src/locale";
import { failureLabel } from "src/modules/Security";
import { showSuccess } from "src/notifications";

const modes = ["prevent", "detect"] as const;
const confidences = ["critical", "high", "medium"] as const;
const label = (id: string) => intl.formatMessage({ id });

type CustomPolicy = SecurityPolicy & { id: string };
type Values = { defaults: SecurityGlobal["defaults"]; policies: CustomPolicy[]; base: string };

export default function Settings({ data, hosts }: { data: SecurityGlobal; hosts: SecurityStatus["hosts"] }) {
	const { mutate, isPending } = useSetSecurity();
	const [error, setError] = useState<ReactNode | null>(null);

	// A change waiting for the administrator to confirm what it does to the hosts that follow the global settings
	const [pending, setPending] = useState<Values | null>(null);
	const inheriting = hosts.filter((host) => host.configuration === "inherit");

	const initialValues: Values = {
		// "Monitor only" is Recommended in Detect mode
		defaults: {
			...data.defaults,
			policy: data.defaults.policy === "monitor" ? "recommended" : data.defaults.policy,
		},
		policies: Object.entries(data.policies).map(([id, policy]) => ({ id, ...policy })) as CustomPolicy[],
		base: data.base,
	};

	const onSubmit = (values: Values) => {
		const changed = (["policy", "mode", "failOpen"] as const).some(
			(key) => String(values.defaults[key]) !== String(initialValues.defaults[key]),
		);
		if (changed && inheriting.length) setPending(values);
		else save(values);
	};

	const save = (values: Values) => {
		setPending(null);
		setError(null);
		mutate(
			{
				defaults: {
					...values.defaults,
					failOpen: String(values.defaults.failOpen) === "true",
					retentionDays: Number(values.defaults.retentionDays),
				},
				policies: Object.fromEntries(values.policies.map(({ id, ...policy }) => [id, policy])),
				base: values.base,
			},
			{
				onError: (err: Error) => setError(err.message),
				onSuccess: () => showSuccess(label("security.settings-saved")),
			},
		);
	};

	return (
		<div className="card mt-4">
			<div className="card-header">
				<h3 className="card-title">
					<T id="security.defaults" />
				</h3>
			</div>
			<Formik initialValues={initialValues} onSubmit={onSubmit}>
				{({ values, setFieldValue }) => (
					<Form className="card-body">
						<Alert variant="danger" show={!!error} onClose={() => setError(null)} dismissible>
							{error}
						</Alert>
						<label className="form-check form-switch mb-3" htmlFor="protectNewHosts">
							<Field
								id="protectNewHosts"
								name="defaults.protectNewHosts"
								type="checkbox"
								className="form-check-input"
							/>
							<span className="form-check-label">
								<T id="security.protect-new" />
							</span>
						</label>
						<div className="row">
							<div className="col-md-6 mb-3">
								<label className="form-label" htmlFor="defaultPolicy">
									<T id="security.default-policy" />
								</label>
								<select
									id="defaultPolicy"
									className="form-select"
									value={values.defaults.policy in data.builtin ? values.defaults.policy : "custom"}
									onChange={(event) =>
										setFieldValue(
											"defaults.policy",
											event.target.value === "custom"
												? values.policies[0]?.id
												: event.target.value,
										)
									}
								>
									{["recommended", "strict"].map((id) => (
										<option key={id} value={id}>
											{data.builtin[id]?.name}
										</option>
									))}
									<option value="custom" disabled={!values.policies.length}>
										{label("security.configuration.custom")}
									</option>
								</select>
								{values.defaults.policy in data.builtin ? null : (
									<Field
										as="select"
										name="defaults.policy"
										className="form-select mt-2"
										aria-label={label("security.custom-policies")}
									>
										{values.policies.map((policy) => (
											<option key={policy.id} value={policy.id}>
												{policy.name}
											</option>
										))}
									</Field>
								)}
							</div>
							<div className="col-md-6 mb-3">
								<label className="form-label" htmlFor="defaultMode">
									<T id="security.mode" />
								</label>
								<Field as="select" id="defaultMode" name="defaults.mode" className="form-select">
									{modes.map((mode) => (
										<option key={mode} value={mode}>
											{label(`security.mode.${mode}`)}
										</option>
									))}
								</Field>
							</div>
							<div className="col-md-6 mb-3">
								<label className="form-label" htmlFor="defaultFailure">
									<T id="security.failure" />
								</label>
								<Field as="select" id="defaultFailure" name="defaults.failOpen" className="form-select">
									{[false, true].map((value) => (
										<option key={String(value)} value={String(value)}>
											{label(failureLabel(value))}
										</option>
									))}
								</Field>
								<div className="form-text">
									<T id="security.failure.help" />
								</div>
							</div>
							<div className="col-md-6 mb-3">
								<label className="form-label" htmlFor="retentionDays">
									<T id="security.retention" />
								</label>
								<Field
									id="retentionDays"
									name="defaults.retentionDays"
									type="number"
									min={1}
									max={3650}
									className="form-control"
								/>
							</div>
						</div>
						<span className="form-label">
							<T id="security.custom-policies" />
						</span>
						{values.policies.map((policy, index) => (
							<div className="input-group mb-2" key={policy.id}>
								<Field
									name={`policies.${index}.name`}
									className="form-control"
									aria-label={label("security.policy-name")}
									required
								/>
								<Field
									as="select"
									name={`policies.${index}.mode`}
									className="form-select"
									aria-label={label("security.mode")}
								>
									{modes.map((mode) => (
										<option key={mode} value={mode}>
											{label(`security.mode.${mode}`)}
										</option>
									))}
								</Field>
								<Field
									as="select"
									name={`policies.${index}.confidence`}
									className="form-select"
									aria-label={label("security.confidence")}
								>
									{confidences.map((level) => (
										<option key={level} value={level}>
											{label(`security.confidence.${level}`)}
										</option>
									))}
								</Field>
								<button
									type="button"
									className="btn"
									onClick={() =>
										setFieldValue(
											"policies",
											values.policies.filter((_, i) => i !== index),
										)
									}
								>
									<T id="security.remove" />
								</button>
							</div>
						))}
						<div className="mb-3">
							<button
								type="button"
								className="btn btn-sm"
								onClick={() =>
									setFieldValue("policies", [
										...values.policies,
										// Letters and digits only: ids are object keys, which the API client case-converts
										{
											id: `p${Date.now().toString(36)}`,
											name: "",
											mode: "prevent",
											confidence: "high",
										},
									])
								}
							>
								<T id="security.add-policy" />
							</button>
						</div>
						<details className="mb-3">
							<summary>
								<T id="security.base-policy" />
							</summary>
							<Field
								as="textarea"
								name="base"
								rows={20}
								className="form-control font-monospace mt-2"
								aria-label={label("security.base-policy")}
							/>
						</details>
						<Button type="submit" actionType="primary" isLoading={isPending} disabled={isPending}>
							<T id="save" />
						</Button>
					</Form>
				)}
			</Formik>
			<Modal show={!!pending} onHide={() => setPending(null)}>
				<Modal.Header closeButton>
					<Modal.Title>
						<T id="security.defaults" />
					</Modal.Title>
				</Modal.Header>
				{pending ? (
					<Modal.Body>
						<p>
							<T id="security.defaults.confirm" data={{ total: inheriting.length }} />
						</p>
						<p className="mb-0">
							<strong>
								<T
									id="security.effective-mode"
									data={{ mode: label(`security.mode.${pending.defaults.mode}`) }}
								/>
							</strong>
							<br />
							<T id="security.failure" />:{" "}
							<T id={failureLabel(String(pending.defaults.failOpen) === "true")} />
						</p>
					</Modal.Body>
				) : null}
				<Modal.Footer>
					<Button onClick={() => setPending(null)}>
						<T id="cancel" />
					</Button>
					<Button actionType="primary" className="ms-auto" onClick={() => pending && save(pending)}>
						<T id="save" />
					</Button>
				</Modal.Footer>
			</Modal>
		</div>
	);
}

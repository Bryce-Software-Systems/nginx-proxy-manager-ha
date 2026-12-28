import { Field, Form, Formik } from "formik";
import { type ReactNode, useState } from "react";
import { Alert } from "react-bootstrap";
import type { SecurityGlobal, SecurityPolicy } from "src/api/backend";
import { Button } from "src/components";
import { useSetSecurity } from "src/hooks";
import { intl, T } from "src/locale";
import { showSuccess } from "src/notifications";

const modes = ["prevent", "detect"] as const;
const confidences = ["critical", "high", "medium"] as const;
const label = (id: string) => intl.formatMessage({ id });

type CustomPolicy = SecurityPolicy & { id: string };

export default function Settings({ data }: { data: SecurityGlobal }) {
	const { mutate, isPending } = useSetSecurity();
	const [error, setError] = useState<ReactNode | null>(null);

	const initialValues = {
		defaults: data.defaults,
		policies: Object.entries(data.policies).map(([id, policy]) => ({ id, ...policy })) as CustomPolicy[],
		base: data.base,
	};

	const onSubmit = (values: typeof initialValues) => {
		setError(null);
		mutate(
			{
				defaults: { ...values.defaults, retentionDays: Number(values.defaults.retentionDays) },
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
								<Field as="select" id="defaultPolicy" name="defaults.policy" className="form-select">
									{[
										...Object.entries(data.builtin).map(([id, policy]) => [id, policy.name]),
										...values.policies.map((policy) => [policy.id, policy.name]),
									].map(([id, name]) => (
										<option key={id} value={id}>
											{name}
										</option>
									))}
								</Field>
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
		</div>
	);
}

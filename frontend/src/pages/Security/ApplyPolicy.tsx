import { useState } from "react";
import { Alert } from "react-bootstrap";
import Modal from "react-bootstrap/Modal";
import type { SecurityStatus } from "src/api/backend";
import { Button } from "src/components";
import { useApplySecurityPolicy } from "src/hooks";
import { intl, T } from "src/locale";
import { showSuccess } from "src/notifications";

type Hosts = SecurityStatus["hosts"];

// Makes existing hosts inherit the global policy, after showing which ones change
export default function ApplyPolicy({ hosts, policy, mode }: { hosts: Hosts; policy: string; mode: string }) {
	const { mutate, isPending } = useApplySecurityPolicy();
	// The hosts as they were when the dialog opened, so that the list does not change under the administrator
	const [affected, setAffected] = useState<Hosts | null>(null);
	const [skipped, setSkipped] = useState<number[]>([]);
	const [error, setError] = useState("");
	const modeName = intl.formatMessage({ id: `security.mode.${mode}` });
	const candidates = hosts.filter((host) => host.configuration !== "inherit");
	const chosen = (affected ?? []).filter((host) => !skipped.includes(host.id)).map((host) => host.id);

	const open = () => {
		setSkipped([]);
		setError("");
		setAffected(candidates);
	};

	const toggle = (id: number) =>
		setSkipped(skipped.includes(id) ? skipped.filter((item) => item !== id) : [...skipped, id]);

	const apply = () =>
		mutate(chosen, {
			onError: (err: Error) => setError(err.message),
			onSuccess: () => {
				showSuccess(intl.formatMessage({ id: "security.saved-pending" }));
				setAffected(null);
			},
		});

	return (
		<div className="card-body border-bottom">
			<button type="button" className="btn" onClick={open} disabled={!candidates.length}>
				<T id="security.apply" />
			</button>
			{candidates.length ? null : (
				<span className="ms-2 text-secondary">
					<T id="security.apply.none" />
				</span>
			)}
			<Modal show={!!affected} onHide={() => setAffected(null)} scrollable>
				<Modal.Header closeButton>
					<Modal.Title>
						<T id="security.apply" />
					</Modal.Title>
				</Modal.Header>
				<Modal.Body>
					<Alert variant="danger" show={!!error}>
						{error}
					</Alert>
					<p>
						<T id="security.apply.confirm" data={{ name: policy }} />
					</p>
					<p>
						<strong>
							<T id="security.effective-mode" data={{ mode: modeName }} />
						</strong>
					</p>
					{affected?.map((host) => (
						<label className="form-check" key={host.id}>
							<input
								type="checkbox"
								className="form-check-input"
								checked={!skipped.includes(host.id)}
								onChange={() => toggle(host.id)}
							/>
							<span className="form-check-label">
								{host.domainNames.join(", ")}
								<span className="badge bg-secondary-lt ms-2">
									<T id={`security.configuration.${host.configuration}`} />
								</span>
								<span className="ms-2 text-secondary">
									<T
										id={
											host.configuration === "disabled"
												? "security.off"
												: `security.mode.${host.mode}`
										}
									/>
									{" → "}
									{modeName}
								</span>
							</span>
						</label>
					))}
				</Modal.Body>
				<Modal.Footer>
					<Button onClick={() => setAffected(null)}>
						<T id="cancel" />
					</Button>
					<Button
						actionType="primary"
						className="ms-auto"
						onClick={apply}
						isLoading={isPending}
						disabled={isPending || !chosen.length}
					>
						<T id="security.apply.button" data={{ total: chosen.length }} />
					</Button>
				</Modal.Footer>
			</Modal>
		</div>
	);
}

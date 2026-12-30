import { Fragment, type ReactNode, useRef, useState } from "react";
import { Alert } from "react-bootstrap";
import Modal from "react-bootstrap/Modal";
import type { SecurityModelStatus } from "src/api/backend";
import { Button } from "src/components";
import { useActivateSecurityModel, useSecurityModel, useUploadSecurityModel } from "src/hooks";
import { intl, T } from "src/locale";

const portal = "https://my.openappsec.io/";
// The version the bundled model declares starts like this
const isBasic = (version: string) => /^simple model/i.test(version);
const megabytes = (bytes: number) => `${(bytes / 1048576).toFixed(1)} MB`;
const kind = (advanced: boolean) => (
	<span className={`badge ${advanced ? "bg-purple-lt" : "bg-blue-lt"}`}>
		<T id={advanced ? "security.model.advanced" : "security.model.basic"} />
	</span>
);

// The model in force: the chosen one once every replica has it, until then the one before it
export function activeModel(data: SecurityModelStatus) {
	const id = data.state === "rolling" ? data.previous : data.target;
	const archive = data.models.find((model) => model.id === id);
	if (archive) return { advanced: true, archive, version: archive.version };
	const version = data.replicas.find((replica) => replica.version)?.version ?? "";
	// Before anything is chosen, a model mounted into the containers may be in use
	return { advanced: !data.selected && !!version && !isBasic(version), archive: null, version };
}

export default function Model() {
	const model = useSecurityModel();
	const upload = useUploadSecurityModel();
	const activate = useActivateSecurityModel();
	const input = useRef<HTMLInputElement>(null);
	const [error, setError] = useState<ReactNode | null>(null);
	const [confirm, setConfirm] = useState<{ id: number | null } | null>(null);

	const data = model.data;
	if (!data) {
		return model.error ? (
			<Alert variant="danger" className="mt-4">
				{model.error.message}
			</Alert>
		) : null;
	}

	const active = activeModel(data);
	const onError = (err: Error) => setError(err.message);
	const onFile = (file?: File) => {
		if (!file) return;
		setError(null);
		if (file.size > data.limits.archive) {
			setError(<T id="security.model.too-large" data={{ size: megabytes(data.limits.archive) }} />);
		} else {
			upload.mutate(file, { onError });
		}
		if (input.current) input.current.value = "";
	};
	const apply = () => {
		if (!confirm) return;
		setError(null);
		activate.mutate(confirm.id, { onError, onSettled: () => setConfirm(null) });
	};
	const facts: [string, ReactNode][] = [
		["security.model.active", kind(active.advanced)],
		["security.model.version", active.version || "—"],
		[
			"security.model.uploaded",
			active.archive ? new Date(active.archive.uploadedAt).toLocaleString() : "—",
		],
		["security.model.size", active.archive ? megabytes(active.archive.size) : "—"],
		["security.model.checksum", active.archive ? <code key="sha">{active.archive.sha256}</code> : "—"],
	];
	const canRevert = data.appsec && !(data.selected && data.target === null) && active.advanced;

	return (
		<div className="card mt-4">
			<div className="card-header">
				<h3 className="card-title">
					<T id="security.model" />
				</h3>
				<a className="ms-auto" href={portal} target="_blank" rel="noreferrer">
					<T id="security.model.download" />
				</a>
			</div>
			<div className="card-body">
				<Alert variant="danger" show={!!error} onClose={() => setError(null)} dismissible>
					{error}
				</Alert>
				{data.state === "rolling" ? (
					<Alert variant="info">
						<T id="security.model.rolling" />
					</Alert>
				) : null}
				{data.state === "rolled_back" ? (
					<Alert variant="danger">
						<T id="security.model.rolled-back" data={{ reason: data.error }} />
					</Alert>
				) : null}
				<dl className="row mb-3">
					{facts.map(([label, value]) => (
						<Fragment key={label}>
							<dt className="col-sm-3">
								<T id={label} />
							</dt>
							<dd className="col-sm-9 text-break">{value}</dd>
						</Fragment>
					))}
				</dl>
				<input
					ref={input}
					type="file"
					accept=".tgz,.gz,application/gzip"
					className="d-none"
					aria-label={intl.formatMessage({ id: "security.model.upload" })}
					onChange={(e) => onFile(e.target.files?.[0])}
				/>
				<div className="btn-list">
					<Button
						actionType="primary"
						isLoading={upload.isPending}
						disabled={!data.appsec || upload.isPending}
						onClick={() => input.current?.click()}
					>
						<T id="security.model.upload" />
					</Button>
					{canRevert ? (
						<Button onClick={() => setConfirm({ id: null })}>
							<T id="security.model.revert" />
						</Button>
					) : null}
				</div>
				<div className="form-hint mt-2">
					<T id="security.model.hint" data={{ size: megabytes(data.limits.archive) }} />
				</div>
			</div>
			{data.models.length ? (
				<div className="table-responsive">
					<table className="table table-vcenter card-table">
						<thead>
							<tr>
								{["version", "uploaded", "size", "checksum"].map((column) => (
									<th key={column}>
										<T id={`security.model.${column}`} />
									</th>
								))}
								<th />
							</tr>
						</thead>
						<tbody>
							{data.models.map((item) => (
								<tr key={item.id}>
									<td>
										{item.version}
										{item.error ? <div className="text-danger small">{item.error}</div> : null}
									</td>
									<td>{new Date(item.uploadedAt).toLocaleString()}</td>
									<td>{megabytes(item.size)}</td>
									<td>
										<code title={item.sha256}>{item.sha256.slice(0, 16)}…</code>
									</td>
									<td className="text-end">
										{item.id === data.target ? (
											<span className="badge bg-green-lt">
												<T id="security.model.selected" />
											</span>
										) : (
											<button
												type="button"
												className="btn btn-sm"
												onClick={() => setConfirm({ id: item.id })}
											>
												<T id="security.model.activate" />
											</button>
										)}
									</td>
								</tr>
							))}
						</tbody>
					</table>
				</div>
			) : null}
			{data.replicas.length ? (
				<div className="table-responsive">
					<table className="table table-vcenter card-table">
						<thead>
							<tr>
								{[
									"security.instance",
									"security.model",
									"security.model.version",
									"security.state",
									"security.detail",
								].map((column) => (
									<th key={column}>
										<T id={column} />
									</th>
								))}
							</tr>
						</thead>
						<tbody>
							{data.replicas.map((replica) => (
								<tr key={replica.name}>
									<td>{replica.name}</td>
									<td>{kind(!isBasic(replica.version))}</td>
									<td>{replica.version}</td>
									<td>
										<span className={`badge ${replica.healthy ? "bg-green-lt" : "bg-red-lt"}`}>
											<T
												id={
													replica.secondsSinceSeen < 30
														? `security.model.state.${replica.state}`
														: "security.model.state.unreachable"
												}
											/>
										</span>
									</td>
									<td>{replica.detail}</td>
								</tr>
							))}
						</tbody>
					</table>
				</div>
			) : null}
			<Modal show={!!confirm} onHide={() => setConfirm(null)}>
				<Modal.Header closeButton>
					<Modal.Title>
						<T id={confirm?.id === null ? "security.model.revert" : "security.model.activate"} />
					</Modal.Title>
				</Modal.Header>
				<Modal.Body>
					<T id={confirm?.id === null ? "security.model.revert-confirm" : "security.model.activate-confirm"} />
				</Modal.Body>
				<Modal.Footer>
					<Button onClick={() => setConfirm(null)}>
						<T id="cancel" />
					</Button>
					<Button actionType="primary" className="ms-auto" isLoading={activate.isPending} onClick={apply}>
						<T id={confirm?.id === null ? "security.model.revert" : "security.model.activate"} />
					</Button>
				</Modal.Footer>
			</Modal>
		</div>
	);
}

import { Fragment, type ReactNode, useState } from "react";
import { Alert } from "react-bootstrap";
import type { SecurityApplication, SecurityFigures, SecurityWindow } from "src/api/backend";
import { Button, Loading } from "src/components";
import { useSecurityStatistics } from "src/hooks";
import { intl, T } from "src/locale";
import { showProxyHostModal } from "src/modals";

const windows: SecurityWindow[] = ["24h", "7d", "30d"];

const unknown = (
	<span className="text-secondary">
		<T id="security.unknown" />
	</span>
);
// null is something nothing reported, which must not read as zero
const value = (item: number | string | null | undefined, suffix = ""): ReactNode =>
	item === null || item === undefined ? unknown : `${item.toLocaleString()}${suffix}`;

const levels = (figures: SecurityFigures["confidence"]) =>
	figures ? `${figures.low} / ${figures.medium} / ${figures.high}` : unknown;

function Detail({ app }: { app: SecurityApplication }) {
	const learning = app.learning;
	const statistics = learning?.statistics;
	const facts: [string, ReactNode][] = [
		["security.learning.next", value(statistics?.nextLevel)],
		["security.learning.why", value(statistics?.recommendationDetail)],
		["security.learning.elapsed", value(statistics?.elapsed)],
		["security.learning.requests", value(statistics?.totalRequests)],
		["security.learning.sources", value(statistics?.uniqueSources)],
		["security.learning.urls", value(statistics?.uniqueUrls)],
		["security.learning.legitimate", value(statistics?.legitimateRequests)],
		["security.learning.malicious", value(statistics?.maliciousRequests)],
		[
			"security.learning.threats",
			app.threats
				? `${app.threats.info} / ${app.threats.low} / ${app.threats.medium} / ${app.threats.high}`
				: unknown,
		],
		[
			"security.learning.responses",
			app.responses
				? `${app.responses.ok} / ${app.responses.clientError} / ${app.responses.serverError}`
				: unknown,
		],
		["security.learning.computed", value(learning ? new Date(learning.computedAt).toLocaleString() : null)],
	];
	return (
		<div className="p-2">
			<dl className="row mb-2">
				{facts.map(([label, fact]) => (
					<Fragment key={label}>
						<dt className="col-sm-4">
							<T id={label} />
						</dt>
						<dd className="col-sm-8">{fact}</dd>
					</Fragment>
				))}
			</dl>
			<h4>
				<T id="security.review" />
			</h4>
			{!learning ? (
				<div>{unknown}</div>
			) : !learning.suggestions.length ? (
				<div className="text-secondary">
					<T id="security.review.none" />
				</div>
			) : (
				<>
					<p className="text-secondary">
						<T id="security.review.help" />
					</p>
					<ul>
						{learning.suggestions.map((item) => (
							<li key={`${item.type}-${item.title}-${item.severity}`}>
								<code>{item.title}</code> ({item.type}, {item.severity}):{" "}
								<T
									id="security.review.counts"
									data={{ events: item.events, sources: item.sources, urls: item.urls }}
								/>
								{item.attackTypes.length ? ` — ${item.attackTypes.join(", ")}` : ""}
							</li>
						))}
					</ul>
				</>
			)}
			<Button size="sm" onClick={() => showProxyHostModal(app.hostId)}>
				<T id="security.review.open-host" />
			</Button>
		</div>
	);
}

export default function Learning() {
	const [window, setWindow] = useState<SecurityWindow>("24h");
	const [open, setOpen] = useState("");
	const { data, isLoading, error } = useSecurityStatistics(window);

	const columns = [
		"security.host",
		"security.mode",
		"security.learning.level",
		"security.learning.recommendation",
		"security.requests",
		"security.threat-percent",
		"security.blocked-requests",
		"security.confidence-levels",
		"security.failures.refused-allowed",
	];
	const failures = (figures: SecurityFigures) => (
		<>
			{value(figures.failuresBlocked)} / {value(figures.failuresAllowed)}
		</>
	);

	return (
		<div className="card mt-4">
			<div className="card-header">
				<h3 className="card-title">
					<T id="security.learning" />
				</h3>
				<div className="card-actions btn-group">
					{windows.map((item) => (
						<button
							key={item}
							type="button"
							className={`btn btn-sm ${item === window ? "btn-primary" : ""}`}
							aria-pressed={item === window}
							onClick={() => setWindow(item)}
						>
							<T id={`security.window.${item}`} />
						</button>
					))}
				</div>
			</div>
			{isLoading ? <Loading /> : null}
			{error ? (
				<Alert variant="danger" className="m-3">
					{error.message}
				</Alert>
			) : null}
			{data ? (
				<>
					<div className="card-body">
						{!data.learningConfigured ? (
							<Alert variant="info">
								<T id="security.learning.unconfigured" />
							</Alert>
						) : null}
						{data.learningRun.error ? (
							<Alert variant="warning">
								<T id="security.learning.error" data={{ error: data.learningRun.error }} />
							</Alert>
						) : null}
						<div className="datagrid">
							{(
								[
									["security.requests", value(data.totals.requests)],
									["security.threat-percent", value(data.totals.threatPercent, " %")],
									["security.blocked-requests", value(data.totals.blocked)],
									["security.confidence-levels", levels(data.totals.confidence)],
									["security.failures.refused-allowed", failures(data.totals)],
									[
										"security.coverage",
										data.replicas.length
											? data.replicas
													.map((replica) =>
														intl.formatMessage(
															{ id: "security.coverage.replica" },
															{ name: replica.name, hours: replica.hours },
														),
													)
													.join(", ")
											: unknown,
									],
								] as [string, ReactNode][]
							).map(([label, item]) => (
								<div className="datagrid-item" key={label}>
									<div className="datagrid-title">
										<T id={label} />
									</div>
									<div className="datagrid-content">{item}</div>
								</div>
							))}
						</div>
					</div>
					<div className="table-responsive">
						<table className="table table-vcenter card-table">
							<thead>
								<tr>
									{columns.map((column) => (
										<th key={column}>
											<T id={column} />
										</th>
									))}
								</tr>
							</thead>
							<tbody>
								{data.apps.map((app) => {
									const key = `${app.hostId}-${app.domain}`;
									const statistics = app.learning?.statistics;
									return (
										<Fragment key={key}>
											<tr>
												<td>
													<button
														type="button"
														className="btn btn-link p-0"
														aria-expanded={open === key}
														onClick={() => setOpen(open === key ? "" : key)}
													>
														{app.domain}
													</button>
												</td>
												<td>
													{app.protected ? (
														<T id={`security.mode.${app.mode}`} />
													) : (
														<T id="security.off" />
													)}
												</td>
												<td>
													{value(statistics?.learningLevel)}
													{app.learning?.stale ? (
														<span className="badge bg-yellow-lt ms-2">
															<T id="security.learning.stale" />
														</span>
													) : null}
												</td>
												<td>
													{value(statistics?.recommendation)}
													{app.switchToPrevent ? (
														<span className="badge bg-green-lt ms-2">
															<T id="security.learning.switch" />
														</span>
													) : null}
												</td>
												<td>{value(app.requests)}</td>
												<td>{value(app.threatPercent, " %")}</td>
												<td>{value(app.blocked)}</td>
												<td>{levels(app.confidence)}</td>
												<td>{failures(app)}</td>
											</tr>
											{open === key ? (
												<tr>
													<td colSpan={columns.length}>
														<Detail app={app} />
													</td>
												</tr>
											) : null}
										</Fragment>
									);
								})}
							</tbody>
						</table>
					</div>
				</>
			) : null}
		</div>
	);
}

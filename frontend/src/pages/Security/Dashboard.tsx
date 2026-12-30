import type { ReactNode } from "react";
import { Alert } from "react-bootstrap";
import { Link } from "react-router-dom";
import { Loading } from "src/components";
import { useSecurity, useSecurityEvents, useSecurityStatus } from "src/hooks";
import { intl, T } from "src/locale";
import { showProxyHostModal } from "src/modals";
import ApplyPolicy from "./ApplyPolicy";
import Learning from "./Learning";
import Model from "./Model";
import Settings from "./Settings";

function Section({ title, children }: { title: string; children: ReactNode }) {
	return (
		<div className="card mt-4">
			<div className="card-header">
				<h3 className="card-title">
					<T id={title} />
				</h3>
			</div>
			{children}
		</div>
	);
}

function Table({ columns, rows }: { columns: string[]; rows: { key: string | number; cells: ReactNode[] }[] }) {
	if (!rows.length) {
		return (
			<div className="card-body text-secondary">
				<T id="security.none" />
			</div>
		);
	}
	return (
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
					{rows.map((row) => (
						<tr key={row.key}>
							{row.cells.map((cell, index) => (
								<td key={columns[index]}>{cell}</td>
							))}
						</tr>
					))}
				</tbody>
			</table>
		</div>
	);
}

function Stat({ label, value, color }: { label: string; value: ReactNode; color: string }) {
	return (
		<div className="col-6 col-lg-3">
			<div className="card">
				<div className={`card-status-top bg-${color}`} />
				<div className="card-body">
					<div className="subheader">
						<T id={label} />
					</div>
					<div className="h1 mb-0">{value}</div>
				</div>
			</div>
		</div>
	);
}

const badge = (ok: boolean, label: string) => (
	<span className={`badge ${ok ? "bg-green-lt" : "bg-red-lt"}`}>
		<T id={label} />
	</span>
);

export default function Dashboard() {
	const security = useSecurity();
	const status = useSecurityStatus(!!security.data);
	const events = useSecurityEvents();

	if (security.isLoading || status.isLoading) return <Loading />;
	if (!security.data || !status.data) {
		return (
			<Alert variant="danger" className="mt-4">
				{security.error?.message || status.error?.message}
			</Alert>
		);
	}

	const { hosts, nodes, events: totals, protection } = status.data;
	const agents = nodes.filter((node) => node.kind === "appsec");
	const count = (action: string) =>
		totals.filter((item) => item.action === action).reduce((sum, item) => sum + item.total, 0);
	const hostTotal = (domains: string[], action: string) =>
		totals
			.filter((item) => item.action === action && domains.includes(item.host))
			.reduce((sum, item) => sum + item.total, 0);
	const failureActions = ["InspectionBlocked", "InspectionAllowed"];
	const hostFailures = (domains: string[]) => failureActions.reduce((sum, a) => sum + hostTotal(domains, a), 0);
	const protectedCount = hosts.filter((host) => host.protected).length;
	const pendingCount = hosts.filter((host) => host.enabled && host.deployment.pending.length).length;

	return (
		<>
			{!security.data.appsec ? (
				<Alert variant="warning" className="mt-4">
					<T id="security.waf.unavailable" />
				</Alert>
			) : null}
			{protection.bypassed ? (
				<Alert variant="danger" className="mt-4">
					<T id="security.bypassed" />
				</Alert>
			) : null}
			{pendingCount ? (
				<Alert variant="warning" className="mt-4">
					<T id="security.pending-hosts" data={{ total: pendingCount }} />
				</Alert>
			) : null}
			<div className="row row-cards mt-2">
				<Stat label="security.protected" value={`${protectedCount} / ${hosts.length}`} color="lime" />
				<Stat
					label="security.agents"
					value={`${agents.filter((node) => node.healthy).length} / ${agents.length}`}
					color="teal"
				/>
				<Stat label="security.blocked" value={count("Prevent")} color="red" />
				<Stat label="security.detected" value={count("Detect")} color="yellow" />
				<Stat label="security.failures.blocked" value={count("InspectionBlocked")} color="orange" />
				<Stat label="security.failures.allowed" value={count("InspectionAllowed")} color="azure" />
			</div>

			<Learning />

			<Model />

			<Section title="security.instances">
				<Table
					columns={[
						"security.instance",
						"security.component",
						"security.state",
						"security.revision",
						"security.detail",
					]}
					rows={nodes.map((node) => ({
						key: `${node.name}-${node.kind}`,
						cells: [
							node.name,
							intl.formatMessage({ id: `security.component.${node.kind}` }),
							badge(node.healthy, node.healthy ? "security.healthy" : "security.unhealthy"),
							node.revision,
							node.detail,
						],
					}))}
				/>
			</Section>

			<Section title="security.hosts">
				{security.data.appsec ? (
					<ApplyPolicy
						hosts={hosts}
						policy={
							{ ...security.data.builtin, ...security.data.policies }[security.data.defaults.policy]
								?.name ?? ""
						}
						mode={security.data.defaults.mode}
					/>
				) : null}
				<Table
					columns={[
						"security.host",
						"security.waf",
						"security.deployment-state",
						"security.configuration",
						"security.policy",
						"security.mode",
						"security.exceptions",
						"security.blocked",
						"security.detected",
						"security.failures",
					]}
					rows={hosts.map((host) => ({
						key: host.id,
						cells: [
							<button
								key="host"
								type="button"
								className="btn btn-link p-0"
								onClick={() => showProxyHostModal(host.id)}
							>
								{host.domainNames.join(", ")}
							</button>,
							badge(host.protected, host.protected ? "security.on" : "security.off"),
							host.enabled ? (
								<span
									key="deployment"
									className={`badge ${host.deployment.pending.length ? "bg-yellow-lt" : "bg-green-lt"}`}
									title={host.deployment.pending.join(", ")}
								>
									{host.deployment.active} / {host.deployment.replicas}
								</span>
							) : (
								""
							),
							<T key="configuration" id={`security.configuration.${host.configuration}`} />,
							host.protected ? host.policy : "",
							host.protected ? (
								<span key="mode">
									<T id={`security.mode.${host.mode}`} />
									{host.failOpen ? (
										<span className="badge bg-yellow-lt ms-2">
											<T id="security.fail-open.badge" />
										</span>
									) : null}
								</span>
							) : (
								""
							),
							host.exceptions,
							hostTotal(host.domainNames, "Prevent"),
							hostTotal(host.domainNames, "Detect"),
							hostFailures(host.domainNames),
						],
					}))}
				/>
			</Section>

			<Section title="security.events">
				<Table
					columns={[
						"security.time",
						"security.host",
						"security.action",
						"security.incident",
						"security.event-confidence",
						"security.source",
						"security.request",
						"security.instance",
						"security.count",
					]}
					rows={(events.data ?? []).map((event) => ({
						key: event.id,
						cells: [
							new Date(event.time).toLocaleString(),
							event.host,
							failureActions.includes(event.action) ? (
								<span key="action" className="badge bg-orange-lt">
									<T id={`security.action.${event.action}`} />
								</span>
							) : (
								event.action
							),
							event.incident,
							event.confidence,
							event.sourceIp,
							`${event.method} ${event.path} ${event.matched ? `(${event.matched})` : ""}`,
							event.node,
							event.count,
						],
					}))}
				/>
			</Section>

			<Settings data={security.data} hosts={hosts} />
			<div className="my-3">
				<Link to="/audit-log">
					<T id="security.audit" />
				</Link>
			</div>
		</>
	);
}

import * as api from "./base";

export interface SecurityException {
	type: "url" | "source_ip" | "parameter";
	value: string;
}

export interface HostSecuritySettings {
	waf: {
		enabled: boolean;
		policy: string | null;
		mode: "policy" | "prevent" | "detect";
		failOpen: boolean;
		exceptions: SecurityException[];
	};
	rateLimit: { requestsPerSecond: number; burst: number };
	connectionLimit: number;
	ipAllow: string[];
	ipDeny: string[];
	headers: { contentTypeOptions: boolean; frameOptions: string; referrerPolicy: string };
	maxBodyMb: number;
	verifyBackendTls: boolean;
	clientCa: string;
}

export interface HostSecurity {
	appsec: boolean;
	settings: HostSecuritySettings;
	effective: { policy: string; name: string; mode: string; confidence: string };
}

export interface SecurityPolicy {
	name: string;
	mode: "prevent" | "detect";
	confidence: "critical" | "high" | "medium";
}

export interface SecurityGlobal {
	appsec: boolean;
	defaults: { protectNewHosts: boolean; policy: string; retentionDays: number };
	builtin: Record<string, SecurityPolicy>;
	policies: Record<string, SecurityPolicy>;
	base: string;
}

export interface SecurityStatus {
	appsec: boolean;
	protection: { protected: number; failClosed: number; bypassed: boolean };
	nodes: {
		name: string;
		kind: "npm" | "appsec";
		revision: string;
		healthy: boolean;
		detail: string;
		secondsSinceSeen: number;
	}[];
	events: { host: string; action: string; total: number }[];
	hosts: {
		id: number;
		domainNames: string[];
		enabled: boolean;
		protected: boolean;
		mode: string;
		policy: string;
		failOpen: boolean;
		exceptions: number;
		deployment: { replicas: number; active: number; pending: string[] };
	}[];
}

export interface SecurityEvent {
	id: number;
	time: string;
	node: string;
	host: string;
	action: string;
	incident: string;
	severity: string;
	sourceIp: string;
	method: string;
	path: string;
	matched: string;
	count: number;
}

export async function getSecurity(): Promise<SecurityGlobal> {
	return await api.get({ url: "/security" });
}

export async function updateSecurity(
	data: Pick<SecurityGlobal, "defaults" | "policies" | "base">,
): Promise<SecurityGlobal> {
	return await api.put({ url: "/security", data });
}

export async function getSecurityStatus(): Promise<SecurityStatus> {
	return await api.get({ url: "/security/status" });
}

export async function getSecurityEvents(): Promise<SecurityEvent[]> {
	return await api.get({ url: "/security/events", params: { limit: 100 } });
}

export async function getHostSecurity(id: number): Promise<HostSecurity> {
	return await api.get({ url: `/security/hosts/${id}` });
}

export async function updateHostSecurity(id: number, data: HostSecuritySettings): Promise<HostSecurity> {
	return await api.put({ url: `/security/hosts/${id}`, data });
}

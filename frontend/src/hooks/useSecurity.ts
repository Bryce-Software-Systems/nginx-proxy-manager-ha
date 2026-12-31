import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
	activateSecurityModel,
	applySecurityPolicy,
	getHostSecurity,
	getSecurity,
	getSecurityEvents,
	getSecurityModel,
	getSecurityStatistics,
	getSecurityStatus,
	type HostSecurity,
	type HostSecuritySettings,
	type SecurityEvent,
	type SecurityGlobal,
	type SecurityModelStatus,
	type SecurityStatistics,
	type SecurityStatus,
	type SecurityWindow,
	updateSecurity,
	uploadSecurityModel,
} from "src/api/backend";

export const defaultHostSecurity = (): HostSecuritySettings => ({
	waf: { enabled: false, policy: null, mode: "policy", failOpen: null, exceptions: [] },
	rateLimit: { requestsPerSecond: 0, burst: 0 },
	connectionLimit: 0,
	ipAllow: [],
	ipDeny: [],
	headers: { contentTypeOptions: false, frameOptions: "", referrerPolicy: "" },
	maxBodyMb: 0,
	verifyBackendTls: false,
	clientCa: "",
});

// Only answers for administrators of an HA installation, so it doubles as the feature switch of the interface
const useSecurity = () =>
	useQuery<SecurityGlobal, Error>({ queryKey: ["security"], queryFn: getSecurity, retry: false, staleTime: 60000 });

const useHostSecurity = (id: number | "new", enabled: boolean) =>
	useQuery<HostSecurity | null, Error>({
		queryKey: ["host-security", id],
		queryFn: () => (id === "new" ? Promise.resolve(null) : getHostSecurity(id)),
		enabled,
		retry: false,
		gcTime: 0,
	});

const useSecurityStatus = (enabled = true) =>
	useQuery<SecurityStatus, Error>({
		queryKey: ["security-status"],
		queryFn: getSecurityStatus,
		enabled,
		refetchInterval: 10000,
	});

const useSecurityEvents = () =>
	useQuery<SecurityEvent[], Error>({
		queryKey: ["security-events"],
		queryFn: getSecurityEvents,
		refetchInterval: 10000,
	});

const useSecurityStatistics = (window: SecurityWindow) =>
	useQuery<SecurityStatistics, Error>({
		queryKey: ["security-statistics", window],
		queryFn: () => getSecurityStatistics(window),
		refetchInterval: 60000,
	});

const useSetSecurity = () => {
	const queryClient = useQueryClient();
	return useMutation({
		mutationFn: updateSecurity,
		onSuccess: () => {
			queryClient.invalidateQueries({ queryKey: ["security"] });
			queryClient.invalidateQueries({ queryKey: ["security-status"] });
			queryClient.invalidateQueries({ queryKey: ["audit-logs"] });
		},
	});
};

const useApplySecurityPolicy = () => {
	const queryClient = useQueryClient();
	return useMutation({
		mutationFn: applySecurityPolicy,
		onSuccess: () => {
			queryClient.invalidateQueries({ queryKey: ["security-status"] });
			queryClient.invalidateQueries({ queryKey: ["host-security"] });
			queryClient.invalidateQueries({ queryKey: ["audit-logs"] });
		},
	});
};

const useSecurityModel = () =>
	useQuery<SecurityModelStatus, Error>({
		queryKey: ["security-model"],
		queryFn: getSecurityModel,
		refetchInterval: 5000,
	});

const useModelChange = <T>(mutationFn: (value: T) => Promise<unknown>) => {
	const queryClient = useQueryClient();
	return useMutation({
		mutationFn,
		onSettled: () => {
			queryClient.invalidateQueries({ queryKey: ["security-model"] });
			queryClient.invalidateQueries({ queryKey: ["audit-logs"] });
		},
	});
};

const useUploadSecurityModel = () => useModelChange(uploadSecurityModel);
const useActivateSecurityModel = () => useModelChange(activateSecurityModel);

export {
	useActivateSecurityModel,
	useApplySecurityPolicy,
	useHostSecurity,
	useSecurity,
	useSecurityEvents,
	useSecurityModel,
	useSecurityStatistics,
	useSecurityStatus,
	useSetSecurity,
	useUploadSecurityModel,
};

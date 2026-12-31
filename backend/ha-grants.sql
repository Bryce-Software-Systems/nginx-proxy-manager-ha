-- What the restricted runtime role may do. Applied by the migration job (lib/ha-schema.js), which puts the role's name
-- in place of npm_runtime. Every new table needs a line here.
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public,npm_ha TO npm_runtime;
GRANT SELECT ON public.migrations,npm_ha.cluster,npm_ha.history,npm_ha.state TO npm_runtime;
GRANT UPDATE (payload,revision,renew_after) ON npm_ha.state TO npm_runtime;
GRANT SELECT,INSERT,UPDATE,DELETE ON npm_ha.appsec_object TO npm_runtime;
GRANT SELECT,INSERT,DELETE ON npm_ha.security_event TO npm_runtime;
GRANT SELECT,INSERT,UPDATE,DELETE ON npm_ha.model,npm_ha.model_chunk,npm_ha.model_replica TO npm_runtime;
GRANT SELECT,UPDATE ON npm_ha.model_rollout TO npm_runtime;
GRANT SELECT,INSERT,UPDATE,DELETE ON npm_ha.traffic,npm_ha.learning TO npm_runtime;
GRANT SELECT,UPDATE ON npm_ha.learning_run TO npm_runtime;
GRANT USAGE ON ALL SEQUENCES IN SCHEMA npm_ha TO npm_runtime;
GRANT SELECT,INSERT,UPDATE,DELETE ON npm_ha.node TO npm_runtime;
GRANT SELECT,INSERT,DELETE ON npm_ha.acme,npm_ha.challenge TO npm_runtime;
GRANT SELECT,INSERT,UPDATE,DELETE ON public."user",user_permission,auth,audit_log,certificate,proxy_host,dead_host,redirection_host,stream,access_list,access_list_auth,access_list_client,setting TO npm_runtime;
GRANT USAGE ON ALL SEQUENCES IN SCHEMA public TO npm_runtime;

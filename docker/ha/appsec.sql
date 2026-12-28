-- The open-appsec container reads its policy and keeps learning data. It cannot read proxy configuration.
GRANT USAGE ON SCHEMA npm_ha TO npm_appsec;
GRANT SELECT ON npm_ha.cluster,npm_ha.appsec_policy TO npm_appsec;
GRANT SELECT,INSERT,UPDATE,DELETE ON npm_ha.appsec_object,npm_ha.node TO npm_appsec;

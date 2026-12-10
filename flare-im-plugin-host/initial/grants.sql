-- Explicit provisioning by the schema owner; use a role unique to this plugin.
GRANT SELECT,INSERT,UPDATE ON plugin_runtime_apps TO :"runtime_role";
REVOKE ALL ON plugin_runtime_apps FROM PUBLIC;
-- Never grant DELETE: expired rows are durable revocation/revision tombstones.
GRANT SELECT,INSERT,DELETE ON invocation_tickets TO :"runtime_role";
REVOKE ALL ON invocation_tickets FROM PUBLIC;

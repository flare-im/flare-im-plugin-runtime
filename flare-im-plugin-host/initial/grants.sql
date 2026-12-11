-- Explicit provisioning by the schema owner; use a role unique to this plugin.
-- Keep expired application rows as durable revocation and revision tombstones.
GRANT SELECT,INSERT,UPDATE ON plugin_runtime_apps TO :"runtime_role";
REVOKE ALL ON plugin_runtime_apps FROM PUBLIC;
-- UPDATE permits the row locks taken by the expired-ticket pruner.
GRANT SELECT,INSERT,UPDATE,DELETE ON invocation_tickets TO :"runtime_role";
REVOKE ALL ON invocation_tickets FROM PUBLIC;

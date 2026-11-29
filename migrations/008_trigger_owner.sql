-- 008 (M10 audit F-M10-1): the two price-coverage trigger functions (007) are SECURITY DEFINER and were owned by the migration role, which can log in.
-- Every other privileged function is owned by a role that cannot log in. Move them to ts_config (the role the admin change functions run as); it already
-- has the SELECT rights they need, and it is the role whose own writes (entitlements and price-plan assignment) they guard.
-- Changing a function's owner needs the new owner to hold CREATE on the schema, so that right is granted for these two statements only and withdrawn again.
GRANT CREATE ON SCHEMA public TO ts_config;
ALTER FUNCTION chk_entitlement_priced() OWNER TO ts_config;
ALTER FUNCTION chk_plan_covers_entitlements() OWNER TO ts_config;
REVOKE CREATE ON SCHEMA public FROM ts_config;
GRANT SELECT ON price_plan, org_price_plan, org_entitlement TO ts_config;

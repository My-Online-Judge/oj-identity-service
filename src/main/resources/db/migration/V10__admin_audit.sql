-- What admins did through this service (oj-common's package audit): one row per write that asks for a permission.
CREATE TABLE public.t_admin_audit (
    id uuid NOT NULL PRIMARY KEY,
    created_at timestamp with time zone NOT NULL,
    user_id uuid,
    username character varying(255) NOT NULL,
    ip character varying(45),
    method character varying(10) NOT NULL,
    path character varying(512) NOT NULL,
    status integer NOT NULL
);
CREATE INDEX idx_admin_audit_created ON public.t_admin_audit USING btree (created_at DESC);

-- Only SYS_ROOT at first: the log names admins and their addresses, and a language's compile command runs for every
-- submission in it. Another role gets them on the Roles page. ON CONFLICT DO NOTHING, as in V7.
INSERT INTO public.t_permissions (id, created_at, created_by, updated_at, updated_by, description, name) VALUES
  ('a5000000-0000-0000-0000-000000000001', now(), 'SYS', now(), 'SYS', 'Read the admin audit log', 'audit:read'),
  ('a5000000-0000-0000-0000-000000000002', now(), 'SYS', now(), 'SYS', 'Update languages', 'language:update')
ON CONFLICT DO NOTHING;

INSERT INTO public.t_roles_permissions (role_id, permission_id)
SELECT r.id, p.id FROM public.t_roles r, public.t_permissions p
WHERE r.name = 'SYS_ROOT' AND p.name IN ('audit:read', 'language:update')
ON CONFLICT DO NOTHING;

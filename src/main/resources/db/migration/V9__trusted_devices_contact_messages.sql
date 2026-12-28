-- A browser that signed in to an account before: the login limiter counts it apart from unknown clients. token_hash
-- is the SHA-256 hex of the random value in its cookie, never the value itself.
CREATE TABLE public.t_trusted_devices (
    id uuid NOT NULL PRIMARY KEY,
    user_id uuid NOT NULL REFERENCES public.t_users(id),
    token_hash character varying(64) NOT NULL UNIQUE,
    expires_at timestamp without time zone NOT NULL,
    created_at timestamp without time zone NOT NULL,
    updated_at timestamp without time zone NOT NULL,
    created_by character varying(255),
    updated_by character varying(255)
);
CREATE INDEX idx_trusted_devices_user ON public.t_trusted_devices USING btree (user_id);

-- What a visitor wrote to the admins, a banned one included.
CREATE TABLE public.t_contact_messages (
    id uuid NOT NULL PRIMARY KEY,
    message character varying(2000) NOT NULL,
    reply_to character varying(254) NOT NULL,
    username character varying(64),
    ip character varying(45),
    handled boolean NOT NULL,
    created_at timestamp without time zone NOT NULL,
    updated_at timestamp without time zone NOT NULL,
    created_by character varying(255),
    updated_by character varying(255)
);
CREATE INDEX idx_contact_messages_handled_created ON public.t_contact_messages USING btree (handled, created_at DESC);

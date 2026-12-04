--
-- PostgreSQL database dump
--

SET statement_timeout = 0;
SET search_path = public;

CREATE TABLE public.email_subscribers (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    email text NOT NULL,
    created_at timestamp with time zone DEFAULT now()
);

ALTER TABLE public.email_subscribers OWNER TO postgres;

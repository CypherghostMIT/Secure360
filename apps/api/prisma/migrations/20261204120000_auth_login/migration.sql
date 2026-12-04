-- Login and 2FA verification (task 12; L2 §8.2, Figure F13). Hand-written; runs as s360_owner.
--
-- Before the access token exists there is no tenant context, so RLS hides every user. These functions run as their
-- owner and do one narrow thing each; s360_app may call them, nobody else. Every credential change still passes
-- users_guard_update, which needs no context for the columns written here.

-- verify-2fa: the 5-minute MFA token carries the user id only (no org, role or sv), so the row is found by id.
-- Same columns as auth_find_user_by_email: the login fields of L2 Table 14, never names, phone or e-mail.
CREATE FUNCTION public.auth_find_user_by_id(p_user_id uuid)
  RETURNS TABLE (
    id uuid,
    organization_id uuid,
    role public.user_role,
    password_hash text,
    totp_secret_enc bytea,
    totp_last_step bigint,
    is_2fa_enabled boolean,
    must_change_password boolean,
    locked_until timestamptz,
    is_active boolean,
    session_version integer,
    organization_is_active boolean
  )
  LANGUAGE sql STABLE SECURITY DEFINER
  SET search_path = pg_catalog, public, pg_temp
  AS $$
    SELECT u.id, u.organization_id, u.role, u.password_hash, u.totp_secret_enc, u.totp_last_step,
           u.is_2fa_enabled, u.must_change_password, u.locked_until, u.is_active, u.session_version,
           o.is_active
      FROM public.users u
      JOIN public.organizations o ON o.id = u.organization_id
     WHERE u.id = p_user_id
  $$;

-- TOTP replay protection (L2 §8.2): a code is accepted only for a time step greater than the last accepted one.
-- Check and write are one UPDATE, so two requests racing with the same code cannot both pass: the second sees the
-- new totp_last_step and updates nothing. Returns whether the step was accepted.
CREATE FUNCTION public.auth_accept_totp_step(p_user_id uuid, p_step bigint)
  RETURNS boolean
  LANGUAGE sql VOLATILE SECURITY DEFINER
  SET search_path = pg_catalog, public, pg_temp
  AS $$
    WITH accepted AS (
      UPDATE public.users
         SET totp_last_step = p_step
       WHERE id = p_user_id
         AND is_active
         AND p_step > 0
         AND (totp_last_step IS NULL OR totp_last_step < p_step)
      RETURNING 1
    )
    SELECT EXISTS (SELECT 1 FROM accepted)
  $$;

-- last_login_at is outside s360_app's UPDATE grant: only a completed login may set it, with the database clock.
CREATE FUNCTION public.auth_record_login(p_user_id uuid)
  RETURNS void
  LANGUAGE sql VOLATILE SECURITY DEFINER
  SET search_path = pg_catalog, public, pg_temp
  AS $$
    UPDATE public.users SET last_login_at = now() WHERE id = p_user_id AND is_active
  $$;

-- FORCE ROW LEVEL SECURITY applies to the owner too: the two writers above need an UPDATE policy. Scoped to
-- s360_owner, which is never used at runtime (L2 Table 13); runtime roles gain nothing, and their column grants
-- still exclude totp_last_step and last_login_at.
CREATE POLICY users_auth_update ON public.users FOR UPDATE TO s360_owner
  USING (true)
  WITH CHECK (true);

REVOKE EXECUTE ON FUNCTION
  public.auth_find_user_by_id(uuid), public.auth_accept_totp_step(uuid, bigint), public.auth_record_login(uuid)
  FROM PUBLIC;
GRANT EXECUTE ON FUNCTION
  public.auth_find_user_by_id(uuid), public.auth_accept_totp_step(uuid, bigint), public.auth_record_login(uuid)
  TO s360_app;

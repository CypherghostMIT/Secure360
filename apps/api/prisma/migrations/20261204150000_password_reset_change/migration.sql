-- Password reset and change (task 14; L2 §8.2, Table 6). Hand-written; runs as s360_owner.
--
-- forgot-password needs no function: the user is known by then, so the reset token and its e-mail event are
-- written inside withTenant() as that user (password_reset_tokens_own, outbox_events_app_insert). The two
-- password writers are functions because password_hash is outside s360_app's UPDATE grant. Each of them also
-- revokes every refresh token of the user. Otherwise a stolen session could refresh past the change: the access
-- tokens die by the session_version bump that users_guard_update applies to any password change.

CREATE POLICY password_reset_tokens_auth ON public.password_reset_tokens FOR ALL TO s360_owner
  USING (true)
  WITH CHECK (true);

-- Before the reset there is no tenant context: says whose token it is and whether it can still be used, so the
-- service can refuse the user's current password before hashing the new one. Nothing is written.
CREATE FUNCTION public.auth_find_password_reset_token(p_token_hash bytea)
  RETURNS TABLE (user_id uuid, is_usable boolean)
  LANGUAGE sql STABLE SECURITY DEFINER
  SET search_path = pg_catalog, public, pg_temp
  AS $$
    SELECT t.user_id, t.used_at IS NULL AND t.expires_at > now() AND u.is_active AND o.is_active
      FROM public.password_reset_tokens t
      JOIN public.users u ON u.id = t.user_id
      JOIN public.organizations o ON o.id = u.organization_id
     WHERE t.token_hash = p_token_hash
  $$;

-- The reset itself, under a row lock so one token sets one password: the token and every other unused token of the
-- user are spent, the password is replaced, must_change_password is cleared (the user chose it), and every refresh
-- token is revoked. Returns the user's identity and new session version for the Redis cache, or no row.
CREATE FUNCTION public.auth_reset_password(p_token_hash bytea, p_password_hash text)
  RETURNS TABLE (user_id uuid, organization_id uuid, role public.user_role, session_version integer)
  LANGUAGE plpgsql VOLATILE SECURITY DEFINER
  SET search_path = pg_catalog, public, pg_temp
  AS $$
  #variable_conflict use_column
  DECLARE
    v_user uuid;
  BEGIN
    SELECT t.user_id INTO v_user
      FROM public.password_reset_tokens t
      JOIN public.users u ON u.id = t.user_id
      JOIN public.organizations o ON o.id = u.organization_id
     WHERE t.token_hash = p_token_hash AND t.used_at IS NULL AND t.expires_at > now()
       AND u.is_active AND o.is_active
       FOR UPDATE OF t;
    IF v_user IS NULL THEN
      RETURN;
    END IF;
    UPDATE public.password_reset_tokens t SET used_at = now() WHERE t.user_id = v_user AND t.used_at IS NULL;
    UPDATE public.refresh_tokens rt SET revoked_at = now() WHERE rt.user_id = v_user AND rt.revoked_at IS NULL;
    RETURN QUERY
      UPDATE public.users us SET password_hash = p_password_hash, must_change_password = false
       WHERE us.id = v_user
      RETURNING us.id, us.organization_id, us.role, us.session_version;
  END
  $$;

-- change-password by the signed-in user (also the first-login change): acts on the caller only, like the 2FA
-- writers. Returns the new session version, or no row.
CREATE FUNCTION public.auth_change_password(p_user_id uuid, p_password_hash text)
  RETURNS TABLE (session_version integer)
  LANGUAGE plpgsql VOLATILE SECURITY DEFINER
  SET search_path = pg_catalog, public, pg_temp
  AS $$
  #variable_conflict use_column
  BEGIN
    IF p_user_id IS DISTINCT FROM public.app_user_id() THEN
      RETURN;
    END IF;
    UPDATE public.refresh_tokens rt SET revoked_at = now() WHERE rt.user_id = p_user_id AND rt.revoked_at IS NULL;
    RETURN QUERY
      UPDATE public.users us SET password_hash = p_password_hash, must_change_password = false
       WHERE us.id = p_user_id AND us.is_active
      RETURNING us.session_version;
  END
  $$;

REVOKE EXECUTE ON FUNCTION
  public.auth_find_password_reset_token(bytea), public.auth_reset_password(bytea, text),
  public.auth_change_password(uuid, text)
  FROM PUBLIC;
GRANT EXECUTE ON FUNCTION
  public.auth_find_password_reset_token(bytea), public.auth_reset_password(bytea, text),
  public.auth_change_password(uuid, text)
  TO s360_app;

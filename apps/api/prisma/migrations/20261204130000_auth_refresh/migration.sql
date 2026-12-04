-- Refresh token rotation with reuse detection (task 13; L2 §8.2, Figure F13). Hand-written; runs as s360_owner.
--
-- A refresh request has no access token, so there is no tenant context and refresh_tokens_own hides every row.
-- The whole decision (look up, check, rotate or revoke) is one function, one transaction and one row lock: two
-- requests racing with the same token cannot both rotate it, and the loser is treated as a reuse.

-- Rows the owner touches here: every token of one user on reuse, one row otherwise.
CREATE POLICY refresh_tokens_auth ON public.refresh_tokens FOR ALL TO s360_owner
  USING (true)
  WITH CHECK (true);

-- Outcomes:
--   rotated  the token was current: a new token (p_new_id, p_new_hash) of the same family replaces it, 7 days from
--            the database clock (chk_refresh_tokens_expires_at), and the caller signs an access token from the row.
--   reuse    the token was already rotated, so two parties hold the chain: every live token of the user is
--            revoked and session_version is bumped, which kills every access token at its next request (the
--            caller writes the new value to the Redis cache). L2 §8.2 also names a jti deny-list: the version bump
--            covers every live access token, including ones whose jti the server never stored.
--   invalid  unknown, revoked, expired, or the user or organisation is deactivated. Nothing changes.
-- An expired token is never a reuse: a client that slept for a week must not log the user out everywhere.
CREATE FUNCTION public.auth_rotate_refresh_token(p_token_hash bytea, p_new_id uuid, p_new_hash bytea)
  RETURNS TABLE (
    outcome text,
    user_id uuid,
    organization_id uuid,
    role public.user_role,
    session_version integer,
    must_change_password boolean
  )
  LANGUAGE plpgsql VOLATILE SECURITY DEFINER
  SET search_path = pg_catalog, public, pg_temp
  AS $$
  #variable_conflict use_column
  DECLARE
    t public.refresh_tokens%ROWTYPE;
    u record;
    previous_user text;
  BEGIN
    SELECT * INTO t FROM public.refresh_tokens rt WHERE rt.token_hash = p_token_hash FOR UPDATE;
    IF NOT FOUND OR t.revoked_at IS NOT NULL OR t.expires_at <= now() THEN
      RETURN QUERY SELECT 'invalid'::text, NULL::uuid, NULL::uuid, NULL::public.user_role, NULL::integer, NULL::boolean;
      RETURN;
    END IF;

    IF t.replaced_by IS NOT NULL THEN
      UPDATE public.refresh_tokens rt SET revoked_at = now() WHERE rt.user_id = t.user_id AND rt.revoked_at IS NULL;
      -- users_guard_update lets only the user or an ADMIN raise session_version: this is the user's own chain
      -- revoking itself, so the bump runs as them, and the caller's context is restored right after.
      previous_user := current_setting('app.user_id', true);
      PERFORM set_config('app.user_id', t.user_id::text, true);
      UPDATE public.users us SET session_version = us.session_version + 1 WHERE us.id = t.user_id
        RETURNING us.role, us.session_version, us.must_change_password INTO u;
      PERFORM set_config('app.user_id', COALESCE(previous_user, ''), true);
      RETURN QUERY SELECT 'reuse'::text, t.user_id, t.organization_id, u.role, u.session_version, u.must_change_password;
      RETURN;
    END IF;

    SELECT us.role, us.session_version, us.must_change_password, us.is_active AND o.is_active AS can_sign_in INTO u
      FROM public.users us JOIN public.organizations o ON o.id = us.organization_id
     WHERE us.id = t.user_id;
    IF NOT u.can_sign_in THEN
      RETURN QUERY SELECT 'invalid'::text, NULL::uuid, NULL::uuid, NULL::public.user_role, NULL::integer, NULL::boolean;
      RETURN;
    END IF;

    INSERT INTO public.refresh_tokens (id, user_id, organization_id, family_id, token_hash, expires_at)
    VALUES (p_new_id, t.user_id, t.organization_id, t.family_id, p_new_hash, now() + interval '168 hours');
    UPDATE public.refresh_tokens rt SET replaced_by = p_new_id WHERE rt.id = t.id;
    RETURN QUERY SELECT 'rotated'::text, t.user_id, t.organization_id, u.role, u.session_version, u.must_change_password;
  END
  $$;

REVOKE ALL ON FUNCTION public.auth_rotate_refresh_token(bytea, uuid, bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.auth_rotate_refresh_token(bytea, uuid, bytea) TO s360_app;

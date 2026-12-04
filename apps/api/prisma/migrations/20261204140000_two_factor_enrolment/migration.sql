-- 2FA enrolment (task 15; L2 §8.2, Table 6). Hand-written; runs as s360_owner.
--
-- totp_secret_enc and totp_last_step are outside s360_app's UPDATE grant, so a request can never write them with a
-- plain UPDATE. These functions are the only writers. Unlike the pre-authentication functions they act only on the
-- caller: each one checks p_user_id against the tenant context set by withTenant(), so the API cannot enrol or
-- disarm another account even by mistake.
--
-- The secret is written before 2FA is on: setup stores it, enable-2fa turns 2FA on once a code from the app proves
-- the user scanned it. Login ignores the secret while is_2fa_enabled is false.

-- Setup: (re)places the pending secret. Refused while 2FA is on: disabling first needs the password.
CREATE FUNCTION public.auth_store_totp_secret(p_user_id uuid, p_secret_enc bytea)
  RETURNS boolean
  LANGUAGE sql VOLATILE SECURITY DEFINER
  SET search_path = pg_catalog, public, pg_temp
  AS $$
    WITH stored AS (
      UPDATE public.users
         SET totp_secret_enc = p_secret_enc
       WHERE id = p_user_id
         AND id = public.app_user_id()
         AND is_active
         AND NOT is_2fa_enabled
      RETURNING 1
    )
    SELECT EXISTS (SELECT 1 FROM stored)
  $$;

-- enable-2fa: the confirming code's step becomes the last accepted one, so the same code cannot open a session.
-- A step not greater than the last accepted one is a replay, as at login.
CREATE FUNCTION public.auth_enable_totp(p_user_id uuid, p_step bigint)
  RETURNS boolean
  LANGUAGE sql VOLATILE SECURITY DEFINER
  SET search_path = pg_catalog, public, pg_temp
  AS $$
    WITH enabled AS (
      UPDATE public.users
         SET is_2fa_enabled = true, totp_last_step = p_step
       WHERE id = p_user_id
         AND id = public.app_user_id()
         AND is_active
         AND NOT is_2fa_enabled
         AND totp_secret_enc IS NOT NULL
         AND p_step > 0
         AND (totp_last_step IS NULL OR totp_last_step < p_step)
      RETURNING 1
    )
    SELECT EXISTS (SELECT 1 FROM enabled)
  $$;

-- disable-2fa: the secret is erased, not kept. totp_last_step stays (users_guard_update): steps are absolute time
-- counters, so a later re-enrolment still refuses every code already used.
CREATE FUNCTION public.auth_disable_totp(p_user_id uuid)
  RETURNS boolean
  LANGUAGE sql VOLATILE SECURITY DEFINER
  SET search_path = pg_catalog, public, pg_temp
  AS $$
    WITH disabled AS (
      UPDATE public.users
         SET is_2fa_enabled = false, totp_secret_enc = NULL
       WHERE id = p_user_id
         AND id = public.app_user_id()
         AND is_2fa_enabled
      RETURNING 1
    )
    SELECT EXISTS (SELECT 1 FROM disabled)
  $$;

REVOKE EXECUTE ON FUNCTION
  public.auth_store_totp_secret(uuid, bytea), public.auth_enable_totp(uuid, bigint), public.auth_disable_totp(uuid)
  FROM PUBLIC;
GRANT EXECUTE ON FUNCTION
  public.auth_store_totp_secret(uuid, bytea), public.auth_enable_totp(uuid, bigint), public.auth_disable_totp(uuid)
  TO s360_app;

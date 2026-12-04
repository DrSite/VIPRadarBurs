-- ============================================================================
-- TSE Tablo Commercial Kit v2.6.0 (Safe Add-On for Existing Supabase)
-- Uses unique "tablo_" prefixes and IF NOT EXISTS so existing tables stay safe.
-- Run this once in Supabase -> SQL Editor -> New Query -> Run.
-- ============================================================================

CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- 1) Hashed Admin & Publisher Secrets (first-run bootstrap only)
CREATE TABLE IF NOT EXISTS public.tablo_settings (
  id integer PRIMARY KEY DEFAULT 1 CHECK (id = 1),
  admin_secret_hash text NOT NULL,
  publisher_secret_hash text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);

-- 2) Single Live Market Snapshot Row (Sanitized Output Only — No Formulas, No MT5)
CREATE TABLE IF NOT EXISTS public.tablo_snapshots (
  id integer PRIMARY KEY DEFAULT 1 CHECK (id = 1),
  payload jsonb NOT NULL DEFAULT '{}'::jsonb,
  published_at timestamptz NOT NULL DEFAULT now(),
  symbol_count integer NOT NULL DEFAULT 0
);

-- 3) Subscriber Licenses
CREATE TABLE IF NOT EXISTS public.tablo_licenses (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  license_key text UNIQUE NOT NULL,
  customer_name text NOT NULL DEFAULT '',
  plan_name text NOT NULL DEFAULT 'ماهانه',
  max_devices integer NOT NULL DEFAULT 2 CHECK (max_devices >= 1 AND max_devices <= 10),
  is_active boolean NOT NULL DEFAULT true,
  expires_at timestamptz NOT NULL,
  notes text NOT NULL DEFAULT '',
  created_at timestamptz NOT NULL DEFAULT now()
);

-- 4) Bound Devices Per License (Enforces max_devices Limit)
CREATE TABLE IF NOT EXISTS public.tablo_license_devices (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  license_id uuid NOT NULL REFERENCES public.tablo_licenses(id) ON DELETE CASCADE,
  device_id text NOT NULL,
  device_label text NOT NULL DEFAULT '',
  first_seen_at timestamptz NOT NULL DEFAULT now(),
  last_seen_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (license_id, device_id)
);

-- Lock down direct REST table access completely
ALTER TABLE public.tablo_settings ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.tablo_snapshots ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.tablo_licenses ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.tablo_license_devices ENABLE ROW LEVEL SECURITY;

-- Keepalive RPC (Called every 3 days by GitHub Actions so Supabase never pauses)
CREATE OR REPLACE FUNCTION public.tablo_keepalive()
RETURNS jsonb
LANGUAGE sql
SECURITY DEFINER
SET search_path = public, extensions
AS $$
  SELECT jsonb_build_object(
    'ok', true,
    'ts', now(),
    'has_snapshot', EXISTS (SELECT 1 FROM public.tablo_snapshots WHERE id = 1)
  );
$$;

-- Check if initial Admin + Publisher secrets have been claimed
CREATE OR REPLACE FUNCTION public.tablo_is_initialized()
RETURNS jsonb
LANGUAGE sql
SECURITY DEFINER
SET search_path = public, extensions
AS $$
  SELECT jsonb_build_object(
    'initialized', EXISTS (SELECT 1 FROM public.tablo_settings WHERE id = 1)
  );
$$;

-- One-time Atomic First-Run Claim for Admin Password & Publisher Key
CREATE OR REPLACE FUNCTION public.tablo_bootstrap_secrets(
  p_admin_secret text,
  p_publisher_secret text
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, extensions
AS $$
BEGIN
  IF length(trim(coalesce(p_admin_secret, ''))) < 6 THEN
    RETURN jsonb_build_object('ok', false, 'error', 'رمز ادمین باید حداقل ۶ کاراکتر باشد.');
  END IF;
  IF length(trim(coalesce(p_publisher_secret, ''))) < 8 THEN
    RETURN jsonb_build_object('ok', false, 'error', 'کلید ارسال (Publisher) باید حداقل ۸ کاراکتر باشد.');
  END IF;

  INSERT INTO public.tablo_settings (id, admin_secret_hash, publisher_secret_hash)
  VALUES (
    1,
    crypt(trim(p_admin_secret), gen_salt('bf')),
    crypt(trim(p_publisher_secret), gen_salt('bf'))
  )
  ON CONFLICT (id) DO NOTHING;

  IF NOT FOUND THEN
    RETURN jsonb_build_object('ok', false, 'error', 'رمز اولیه قبلاً ثبت شده است.');
  END IF;

  RETURN jsonb_build_object('ok', true);
END;
$$;

-- Publisher RPC: Called automatically by owner's Personal Extension every 60s
CREATE OR REPLACE FUNCTION public.tablo_publish_snapshot(
  p_publisher_secret text,
  p_payload jsonb
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, extensions
AS $$
DECLARE
  v_hash text;
  v_count integer;
BEGIN
  SELECT publisher_secret_hash INTO v_hash FROM public.tablo_settings WHERE id = 1;
  IF v_hash IS NULL THEN
    RETURN jsonb_build_object('ok', false, 'error', 'ابتدا در صفحه admin.html رمز اولیه و کلید ارسال را ثبت کنید.');
  END IF;

  IF crypt(trim(coalesce(p_publisher_secret, '')), v_hash) <> v_hash THEN
    RETURN jsonb_build_object('ok', false, 'error', 'کلید ارسال (Publisher Secret) نادرست است.');
  END IF;

  v_count := coalesce(jsonb_array_length(p_payload->'screenerItems'), 0);

  INSERT INTO public.tablo_snapshots (id, payload, published_at, symbol_count)
  VALUES (1, p_payload, now(), v_count)
  ON CONFLICT (id) DO UPDATE
    SET payload = EXCLUDED.payload,
        published_at = now(),
        symbol_count = EXCLUDED.symbol_count;

  RETURN jsonb_build_object('ok', true, 'published_at', now(), 'symbol_count', v_count);
END;
$$;

-- Subscriber RPC: Validates license + expiry + max_devices before returning market data
CREATE OR REPLACE FUNCTION public.tablo_verify_and_fetch(
  p_license_key text,
  p_device_id text,
  p_device_label text DEFAULT ''
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, extensions
AS $$
DECLARE
  v_lic public.tablo_licenses%ROWTYPE;
  v_snap public.tablo_snapshots%ROWTYPE;
  v_device_count integer;
  v_already_bound boolean;
BEGIN
  SELECT * INTO v_lic
  FROM public.tablo_licenses
  WHERE upper(trim(license_key)) = upper(trim(coalesce(p_license_key, '')));

  IF NOT FOUND THEN
    RETURN jsonb_build_object('ok', false, 'code', 'INVALID_KEY', 'error', 'کد لایسنس معتبر نیست.');
  END IF;

  IF NOT v_lic.is_active THEN
    RETURN jsonb_build_object('ok', false, 'code', 'DISABLED', 'error', 'این لایسنس توسط مدیریت غیرفعال شده است.');
  END IF;

  IF v_lic.expires_at <= now() THEN
    RETURN jsonb_build_object('ok', false, 'code', 'EXPIRED', 'error', 'مدت اشتراک این لایسنس به پایان رسیده است.');
  END IF;

  IF length(trim(coalesce(p_device_id, ''))) < 6 THEN
    RETURN jsonb_build_object('ok', false, 'code', 'INVALID_DEVICE', 'error', 'شناسه مرورگر نامعتبر است.');
  END IF;

  SELECT EXISTS (
    SELECT 1 FROM public.tablo_license_devices
    WHERE license_id = v_lic.id AND device_id = trim(p_device_id)
  ) INTO v_already_bound;

  IF v_already_bound THEN
    UPDATE public.tablo_license_devices
    SET last_seen_at = now(),
        device_label = coalesce(nullif(trim(p_device_label), ''), device_label)
    WHERE license_id = v_lic.id AND device_id = trim(p_device_id);
  ELSE
    SELECT count(*) INTO v_device_count
    FROM public.tablo_license_devices
    WHERE license_id = v_lic.id;

    IF v_device_count >= v_lic.max_devices THEN
      RETURN jsonb_build_object(
        'ok', false,
        'code', 'DEVICE_LIMIT',
        'error', format('حداکثر ظرفیت دستگاه (%s مرورگر) برای این لایسنس پر شده است.', v_lic.max_devices)
      );
    END IF;

    INSERT INTO public.tablo_license_devices (license_id, device_id, device_label)
    VALUES (v_lic.id, trim(p_device_id), left(coalesce(p_device_label, ''), 120));
  END IF;

  SELECT count(*) INTO v_device_count
  FROM public.tablo_license_devices
  WHERE license_id = v_lic.id;

  SELECT * INTO v_snap FROM public.tablo_snapshots WHERE id = 1;

  RETURN jsonb_build_object(
    'ok', true,
    'license', jsonb_build_object(
      'customerName', v_lic.customer_name,
      'planName', v_lic.plan_name,
      'expiresAt', v_lic.expires_at,
      'devicesUsed', v_device_count,
      'maxDevices', v_lic.max_devices
    ),
    'publishedAt', v_snap.published_at,
    'symbolCount', coalesce(v_snap.symbol_count, 0),
    'snapshot', coalesce(v_snap.payload, '{}'::jsonb)
  );
END;
$$;

-- Admin RPC: Protected License Management
CREATE OR REPLACE FUNCTION public.tablo_admin_action(
  p_admin_secret text,
  p_action text,
  p_params jsonb DEFAULT '{}'::jsonb
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, extensions
AS $$
DECLARE
  v_hash text;
  v_new_key text;
  v_days integer;
  v_max_dev integer;
  v_target_id uuid;
  v_snap_time timestamptz;
  v_snap_count integer;
  v_rows jsonb;
BEGIN
  SELECT admin_secret_hash INTO v_hash FROM public.tablo_settings WHERE id = 1;
  IF v_hash IS NULL THEN
    RETURN jsonb_build_object('ok', false, 'error', 'سیستم هنوز راه‌اندازی اولیه نشده است.');
  END IF;

  IF crypt(trim(coalesce(p_admin_secret, '')), v_hash) <> v_hash THEN
    RETURN jsonb_build_object('ok', false, 'error', 'رمز مدیریت اشتباه است.');
  END IF;

  IF p_action = 'LIST_LICENSES' THEN
    SELECT published_at, symbol_count INTO v_snap_time, v_snap_count
    FROM public.tablo_snapshots WHERE id = 1;

    SELECT coalesce(jsonb_agg(row_to_json(t)), '[]'::jsonb) INTO v_rows
    FROM (
      SELECT
        l.id,
        l.license_key,
        l.customer_name,
        l.plan_name,
        l.max_devices,
        l.is_active,
        l.expires_at,
        l.notes,
        l.created_at,
        (SELECT count(*) FROM public.tablo_license_devices d WHERE d.license_id = l.id) AS devices_used
      FROM public.tablo_licenses l
      ORDER BY l.created_at DESC
    ) t;

    RETURN jsonb_build_object(
      'ok', true,
      'snapshotPublishedAt', v_snap_time,
      'snapshotSymbolCount', coalesce(v_snap_count, 0),
      'licenses', v_rows
    );
  ELSIF p_action = 'CREATE_LICENSE' THEN
    v_days := greatest(1, least(730, coalesce((p_params->>'days')::integer, 30)));
    v_max_dev := greatest(1, least(10, coalesce((p_params->>'maxDevices')::integer, 2)));
    v_new_key := upper(trim(coalesce(p_params->>'licenseKey', '')));
    IF length(v_new_key) < 6 THEN
      v_new_key := 'PRO-' || upper(substring(encode(gen_random_bytes(3), 'hex') from 1 for 4))
                || '-' || upper(substring(encode(gen_random_bytes(3), 'hex') from 1 for 4));
    END IF;

    INSERT INTO public.tablo_licenses (
      license_key, customer_name, plan_name, max_devices, expires_at, notes
    ) VALUES (
      v_new_key,
      left(trim(coalesce(p_params->>'customerName', 'مشتری')), 80),
      left(trim(coalesce(p_params->>'planName', 'اشتراک ماهانه')), 40),
      v_max_dev,
      now() + make_interval(days => v_days),
      left(trim(coalesce(p_params->>'notes', '')), 200)
    );
    RETURN jsonb_build_object('ok', true, 'licenseKey', v_new_key);

  ELSIF p_action = 'EXTEND_LICENSE' THEN
    v_target_id := (p_params->>'id')::uuid;
    v_days := greatest(1, least(730, coalesce((p_params->>'days')::integer, 30)));
    UPDATE public.tablo_licenses
    SET expires_at = greatest(expires_at, now()) + make_interval(days => v_days),
        is_active = true
    WHERE id = v_target_id;
    RETURN jsonb_build_object('ok', true);

  ELSIF p_action = 'TOGGLE_LICENSE' THEN
    v_target_id := (p_params->>'id')::uuid;
    UPDATE public.tablo_licenses
    SET is_active = NOT is_active
    WHERE id = v_target_id;
    RETURN jsonb_build_object('ok', true);

  ELSIF p_action = 'RESET_DEVICES' THEN
    v_target_id := (p_params->>'id')::uuid;
    DELETE FROM public.tablo_license_devices WHERE license_id = v_target_id;
    RETURN jsonb_build_object('ok', true);

  ELSIF p_action = 'DELETE_LICENSE' THEN
    v_target_id := (p_params->>'id')::uuid;
    DELETE FROM public.tablo_licenses WHERE id = v_target_id;
    RETURN jsonb_build_object('ok', true);
  END IF;

  RETURN jsonb_build_object('ok', false, 'error', 'عملیات ناشناخته');
END;
$$;

GRANT EXECUTE ON FUNCTION public.tablo_keepalive() TO anon, authenticated;
GRANT EXECUTE ON FUNCTION public.tablo_is_initialized() TO anon, authenticated;
GRANT EXECUTE ON FUNCTION public.tablo_bootstrap_secrets(text, text) TO anon, authenticated;
GRANT EXECUTE ON FUNCTION public.tablo_publish_snapshot(text, jsonb) TO anon, authenticated;
GRANT EXECUTE ON FUNCTION public.tablo_verify_and_fetch(text, text, text) TO anon, authenticated;
GRANT EXECUTE ON FUNCTION public.tablo_admin_action(text, text, jsonb) TO anon, authenticated;

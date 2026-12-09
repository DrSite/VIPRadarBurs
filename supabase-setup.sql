-- ============================================================================
-- TSE Tablo Commercial Kit v2.10.4 (Safe Add-On for Existing Supabase)
-- Supports: Pro & ProMax Tiers + Smart 7-Day Trial (2d ProMax + 5d Pro)
-- Includes: Hardware Fingerprint + IP Anti-Abuse Lock + Device Binding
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

-- 3) Subscriber Licenses (PRO, PROMAX, or TRIAL_AUTO)
CREATE TABLE IF NOT EXISTS public.tablo_licenses (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  license_key text UNIQUE NOT NULL,
  customer_name text NOT NULL DEFAULT '',
  plan_name text NOT NULL DEFAULT 'اشتراک Pro',
  plan_tier text NOT NULL DEFAULT 'PRO',
  is_trial boolean NOT NULL DEFAULT false,
  max_devices integer NOT NULL DEFAULT 2 CHECK (max_devices >= 1 AND max_devices <= 10),
  is_active boolean NOT NULL DEFAULT true,
  expires_at timestamptz NOT NULL,
  notes text NOT NULL DEFAULT '',
  created_at timestamptz NOT NULL DEFAULT now()
);

-- Safe column upgrades if an older v2.6 schema already existed
ALTER TABLE public.tablo_licenses
  ADD COLUMN IF NOT EXISTS plan_tier text NOT NULL DEFAULT 'PRO';
ALTER TABLE public.tablo_licenses
  ADD COLUMN IF NOT EXISTS is_trial boolean NOT NULL DEFAULT false;

-- 4) Bound Devices Per License (Enforces max_devices Hardware Binding)
CREATE TABLE IF NOT EXISTS public.tablo_license_devices (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  license_id uuid NOT NULL REFERENCES public.tablo_licenses(id) ON DELETE CASCADE,
  device_id text NOT NULL,
  device_label text NOT NULL DEFAULT '',
  first_seen_at timestamptz NOT NULL DEFAULT now(),
  last_seen_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (license_id, device_id)
);

-- 5) Free Trial Anti-Abuse Registry (Prevents Multi-Browser & Cache-Clear Re-Claims)
CREATE TABLE IF NOT EXISTS public.tablo_trial_claims (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  hardware_hash text NOT NULL,
  ip_hash text NOT NULL,
  license_id uuid NOT NULL REFERENCES public.tablo_licenses(id) ON DELETE CASCADE,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_tablo_trial_hw ON public.tablo_trial_claims (hardware_hash);
CREATE INDEX IF NOT EXISTS idx_tablo_trial_ip_ts ON public.tablo_trial_claims (ip_hash, created_at DESC);

-- Lock down direct REST table access completely
ALTER TABLE public.tablo_settings ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.tablo_snapshots ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.tablo_licenses ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.tablo_license_devices ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.tablo_trial_claims ENABLE ROW LEVEL SECURITY;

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

-- Smart 7-Day Trial Claim RPC (2 days ProMax + 5 days Pro, anti-abuse hardware + IP locked)
CREATE OR REPLACE FUNCTION public.tablo_claim_trial(
  p_hardware_hash text,
  p_device_id text DEFAULT '',
  p_device_label text DEFAULT ''
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, extensions
AS $$
DECLARE
  v_hw text;
  v_headers jsonb;
  v_ip text;
  v_ip_hash text;
  v_existing public.tablo_trial_claims%ROWTYPE;
  v_lic public.tablo_licenses%ROWTYPE;
  v_new_key text;
  v_new_id uuid;
BEGIN
  v_hw := trim(coalesce(p_hardware_hash, ''));
  IF length(v_hw) < 10 THEN
    RETURN jsonb_build_object('ok', false, 'error', 'شناسه سخت‌افزاری معتبر نیست.');
  END IF;

  v_headers := coalesce(nullif(current_setting('request.headers', true), '')::jsonb, '{}'::jsonb);
  v_ip := trim(coalesce(
    nullif(split_part(coalesce(v_headers->>'x-forwarded-for', ''), ',', 1), ''),
    nullif(v_headers->>'cf-connecting-ip', ''),
    nullif(v_headers->>'x-real-ip', ''),
    'unknown'
  ));
  v_ip_hash := encode(digest(v_ip || ':tablo_trial_ip_v2', 'sha256'), 'hex');

  -- 1) Check if this hardware already claimed a trial
  SELECT * INTO v_existing
  FROM public.tablo_trial_claims
  WHERE hardware_hash = v_hw
  ORDER BY created_at DESC
  LIMIT 1;

  IF FOUND THEN
    SELECT * INTO v_lic FROM public.tablo_licenses WHERE id = v_existing.license_id;
    IF FOUND AND v_lic.is_active AND v_lic.expires_at > now() THEN
      RETURN jsonb_build_object('ok', true, 'licenseKey', v_lic.license_key, 'resumed', true);
    END IF;
    RETURN jsonb_build_object(
      'ok', false,
      'code', 'TRIAL_USED',
      'error', 'دوره ۷ روزه رایگان روی این دستگاه قبلاً استفاده شده است. برای ادامه اشتراک Pro یا ProMax تهیه کنید.'
    );
  END IF;

  -- 2) Block second-browser abuse from the same network IP within 30 days
  IF v_ip <> 'unknown' AND EXISTS (
    SELECT 1 FROM public.tablo_trial_claims
    WHERE ip_hash = v_ip_hash
      AND created_at > now() - interval '30 days'
  ) THEN
    RETURN jsonb_build_object(
      'ok', false,
      'code', 'TRIAL_IP_LIMIT',
      'error', 'روی این اینترنت قبلاً اشتراک ۷ روزه رایگان فعال شده است. هر کاربر فقط یک‌بار امکان دریافت تست رایگان دارد.'
    );
  END IF;

  v_new_key := 'TRY-' || upper(substring(encode(gen_random_bytes(3), 'hex') from 1 for 4))
            || '-' || upper(substring(encode(gen_random_bytes(3), 'hex') from 1 for 4));

  INSERT INTO public.tablo_licenses (
    license_key, customer_name, plan_name, plan_tier, is_trial, max_devices, expires_at, notes
  ) VALUES (
    v_new_key,
    'کاربر تست ۷ روزه',
    'تست ۷ روزه (۲ روز ProMax + ۵ روز Pro)',
    'TRIAL_AUTO',
    true,
    1,
    now() + interval '7 days',
    'Auto 7-day smart trial'
  )
  RETURNING id INTO v_new_id;

  INSERT INTO public.tablo_trial_claims (hardware_hash, ip_hash, license_id)
  VALUES (v_hw, v_ip_hash, v_new_id);

  INSERT INTO public.tablo_license_devices (license_id, device_id, device_label)
  VALUES (v_new_id, v_hw, left(coalesce(nullif(trim(p_device_label), ''), 'Trial Device'), 120))
  ON CONFLICT (license_id, device_id) DO NOTHING;

  RETURN jsonb_build_object('ok', true, 'licenseKey', v_new_key, 'resumed', false);
END;
$$;

-- Subscriber RPC: Validates license + expiry + device binding + effective Pro/ProMax tier
CREATE OR REPLACE FUNCTION public.tablo_verify_and_fetch(
  p_license_key text,
  p_device_id text,
  p_device_label text DEFAULT '',
  p_hardware_hash text DEFAULT ''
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
  v_bind_key text;
  v_effective_tier text;
  v_payload jsonb;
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
    RETURN jsonb_build_object('ok', false, 'code', 'EXPIRED', 'error', 'مدت اشتراک این لایسنس به پایان رسیده است. لطفاً تمدید کنید.');
  END IF;

  v_bind_key := coalesce(nullif(trim(p_hardware_hash), ''), trim(coalesce(p_device_id, '')));
  IF length(v_bind_key) < 6 THEN
    RETURN jsonb_build_object('ok', false, 'code', 'INVALID_DEVICE', 'error', 'شناسه دستگاه نامعتبر است.');
  END IF;

  SELECT EXISTS (
    SELECT 1 FROM public.tablo_license_devices
    WHERE license_id = v_lic.id AND device_id = v_bind_key
  ) INTO v_already_bound;

  IF v_already_bound THEN
    UPDATE public.tablo_license_devices
    SET last_seen_at = now(),
        device_label = coalesce(nullif(trim(p_device_label), ''), device_label)
    WHERE license_id = v_lic.id AND device_id = v_bind_key;
  ELSE
    SELECT count(*) INTO v_device_count
    FROM public.tablo_license_devices
    WHERE license_id = v_lic.id;

    IF v_device_count >= v_lic.max_devices THEN
      RETURN jsonb_build_object(
        'ok', false,
        'code', 'DEVICE_LIMIT',
        'error', format('حداکثر ظرفیت دستگاه مجاز (%s دستگاه) برای این لایسنس پر شده است.', v_lic.max_devices)
      );
    END IF;

    INSERT INTO public.tablo_license_devices (license_id, device_id, device_label)
    VALUES (v_lic.id, v_bind_key, left(coalesce(p_device_label, ''), 120));
  END IF;

  SELECT count(*) INTO v_device_count
  FROM public.tablo_license_devices
  WHERE license_id = v_lic.id;

  -- Compute effective tier dynamically: Trial = first 48h ProMax, remaining 5d Pro
  IF upper(coalesce(v_lic.plan_tier, 'PRO')) = 'PROMAX' THEN
    v_effective_tier := 'PROMAX';
  ELSIF upper(coalesce(v_lic.plan_tier, 'PRO')) = 'TRIAL_AUTO' THEN
    IF now() < (v_lic.created_at + interval '2 days') THEN
      v_effective_tier := 'PROMAX';
    ELSE
      v_effective_tier := 'PRO';
    END IF;
  ELSE
    v_effective_tier := 'PRO';
  END IF;

  SELECT * INTO v_snap FROM public.tablo_snapshots WHERE id = 1;
  v_payload := coalesce(v_snap.payload, '{}'::jsonb);

  -- Enforce Pro vs ProMax server-side: strip Super Filter Mix & Sniper / Golden Laghmeh flags for PRO tier
  IF v_effective_tier <> 'PROMAX' AND (v_payload ? 'screenerItems') THEN
    v_payload := jsonb_set(
      v_payload,
      '{screenerItems}',
      coalesce((
        SELECT jsonb_agg(
          CASE
            WHEN jsonb_typeof(item->'tradePlan') = 'object' THEN
              jsonb_set(item - 'confluenceCount' - 'sniperScore', '{tradePlan,isGoldenLaghmeh}', 'false'::jsonb)
            ELSE
              item - 'confluenceCount' - 'sniperScore'
          END
        )
        FROM jsonb_array_elements(v_payload->'screenerItems') AS item
      ), '[]'::jsonb)
    );
  END IF;

  RETURN jsonb_build_object(
    'ok', true,
    'license', jsonb_build_object(
      'customerName', v_lic.customer_name,
      'planName', v_lic.plan_name,
      'planTier', v_lic.plan_tier,
      'effectiveTier', v_effective_tier,
      'isTrial', v_lic.is_trial,
      'trialProMaxEndsAt', CASE WHEN v_lic.plan_tier = 'TRIAL_AUTO' THEN (v_lic.created_at + interval '2 days') ELSE NULL END,
      'expiresAt', v_lic.expires_at,
      'devicesUsed', v_device_count,
      'maxDevices', v_lic.max_devices
    ),
    'publishedAt', v_snap.published_at,
    'symbolCount', coalesce(v_snap.symbol_count, 0),
    'snapshot', v_payload
  );
END;
$$;

-- Admin RPC: Protected Pro & ProMax License Management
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
  v_tier text;
  v_prefix text;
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
        l.plan_tier,
        l.is_trial,
        l.max_devices,
        l.is_active,
        l.expires_at,
        l.notes,
        l.created_at,
        (SELECT count(*) FROM public.tablo_license_devices d WHERE d.license_id = l.id) AS devices_used,
        (
          SELECT coalesce(jsonb_agg(jsonb_build_object(
            'label', d.device_label,
            'firstSeenAt', d.first_seen_at,
            'lastSeenAt', d.last_seen_at
          ) ORDER BY d.last_seen_at DESC), '[]'::jsonb)
          FROM public.tablo_license_devices d
          WHERE d.license_id = l.id
        ) AS devices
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
    v_tier := upper(trim(coalesce(p_params->>'planTier', 'PRO')));
    IF v_tier NOT IN ('PRO', 'PROMAX') THEN
      v_tier := 'PRO';
    END IF;
    v_prefix := CASE WHEN v_tier = 'PROMAX' THEN 'MAX-' ELSE 'PRO-' END;

    v_new_key := upper(trim(coalesce(p_params->>'licenseKey', '')));
    IF length(v_new_key) < 6 THEN
      v_new_key := v_prefix || upper(substring(encode(gen_random_bytes(3), 'hex') from 1 for 4))
                || '-' || upper(substring(encode(gen_random_bytes(3), 'hex') from 1 for 4));
    END IF;

    INSERT INTO public.tablo_licenses (
      license_key, customer_name, plan_name, plan_tier, is_trial, max_devices, expires_at, notes
    ) VALUES (
      v_new_key,
      left(trim(coalesce(p_params->>'customerName', 'مشتری')), 80),
      left(trim(coalesce(nullif(p_params->>'planName', ''), CASE WHEN v_tier = 'PROMAX' THEN 'اشتراک ProMax کامل' ELSE 'اشتراک Pro استاندارد' END)), 50),
      v_tier,
      false,
      v_max_dev,
      now() + make_interval(days => v_days),
      left(trim(coalesce(p_params->>'notes', '')), 200)
    );
    RETURN jsonb_build_object('ok', true, 'licenseKey', v_new_key, 'planTier', v_tier);

  ELSIF p_action = 'SET_TIER' THEN
    v_target_id := (p_params->>'id')::uuid;
    v_tier := upper(trim(coalesce(p_params->>'planTier', 'PROMAX')));
    IF v_tier NOT IN ('PRO', 'PROMAX') THEN
      v_tier := 'PROMAX';
    END IF;
    UPDATE public.tablo_licenses
    SET plan_tier = v_tier,
        is_trial = false,
        plan_name = CASE WHEN v_tier = 'PROMAX' THEN 'اشتراک ProMax کامل' ELSE 'اشتراک Pro استاندارد' END,
        max_devices = greatest(max_devices, 2)
    WHERE id = v_target_id;
    RETURN jsonb_build_object('ok', true);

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
GRANT EXECUTE ON FUNCTION public.tablo_claim_trial(text, text, text) TO anon, authenticated;
GRANT EXECUTE ON FUNCTION public.tablo_verify_and_fetch(text, text, text, text) TO anon, authenticated;
GRANT EXECUTE ON FUNCTION public.tablo_admin_action(text, text, jsonb) TO anon, authenticated;

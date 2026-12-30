-- Apply as one transaction. Replaces only the existing CPX service RPC.
SET LOCAL lock_timeout = '3s';
CREATE UNIQUE INDEX cpx_one_original_per_transaction
 ON public.cpx_transactions (trans_id) WHERE type IN ('complete','out','bonus');

CREATE TABLE public.cpx_postback_review (
 trans_id text NOT NULL, user_id uuid NOT NULL, event_type text NOT NULL,
 cents integer NOT NULL CHECK (cents > 0), action text NOT NULL,
 created_at timestamptz NOT NULL DEFAULT now(),
 PRIMARY KEY (trans_id,user_id,event_type,cents,action)
);
ALTER TABLE public.cpx_postback_review ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON public.cpx_postback_review FROM PUBLIC, anon, authenticated;
GRANT SELECT ON public.cpx_postback_review TO service_role;
CREATE OR REPLACE FUNCTION public.apply_cpx_postback_v2(p_user_id uuid, p_trans_id text, p_type text, p_cents integer, p_action text)
 RETURNS text
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
DECLARE
  v_original record;
  v_count integer;
  v_inserted integer;
BEGIN
  IF p_user_id IS NULL
     OR NULLIF(btrim(p_trans_id), '') IS NULL
     OR p_cents IS NULL
     OR p_cents <= 0
     OR p_action NOT IN ('credit', 'reverse')
  THEN
    RETURN 'invalid';
  END IF;

  -- Lås profilen, så samtidige saldoændringer
  -- ikke overskriver hinanden.
  PERFORM 1
  FROM public.profiles
  WHERE user_id = p_user_id
  FOR UPDATE;

  IF NOT FOUND THEN
    RETURN 'user_not_found';
  END IF;

  IF p_action = 'credit' THEN
    IF p_type NOT IN ('complete', 'out', 'bonus') THEN
      RETURN 'invalid';
    END IF;

    INSERT INTO public.cpx_transactions
      (user_id, trans_id, type, cents, status)
    VALUES
      (p_user_id, p_trans_id, p_type, p_cents, 1)
    ON CONFLICT (trans_id) WHERE type IN ('complete','out','bonus') DO NOTHING;

    GET DIAGNOSTICS v_inserted = ROW_COUNT;

    IF v_inserted = 0 THEN
      IF EXISTS (SELECT 1 FROM public.cpx_transactions
        WHERE trans_id = p_trans_id AND type IN ('complete','out','bonus')
          AND (type <> p_type OR user_id <> p_user_id OR cents <> p_cents)) THEN
        INSERT INTO public.cpx_postback_review (trans_id, user_id, event_type, cents, action)
          VALUES (p_trans_id, p_user_id, p_type, p_cents, p_action) ON CONFLICT DO NOTHING;
        RETURN 'review_required';
      END IF;
      RETURN 'already_processed';
    END IF;

    UPDATE public.profiles
    SET
      balance_cents =
        COALESCE(balance_cents, 0) + p_cents,
      total_earned_cents =
        COALESCE(total_earned_cents, 0) + p_cents,
      completed_surveys =
        COALESCE(completed_surveys, 0) +
        CASE WHEN p_type = 'complete' THEN 1 ELSE 0 END
    WHERE user_id = p_user_id;

    RETURN 'credited';
  END IF;

  -- CPX sender type=reversal.
  -- Oprindelig type findes i databasen.
  IF p_type NOT IN ('reversal', 'complete', 'out', 'bonus') THEN
    RETURN 'invalid';
  END IF;

  -- Gamle reversals må aldrig genbehandles.
  IF EXISTS (
    SELECT 1
    FROM public.cpx_transactions
    WHERE trans_id = p_trans_id
      AND type = 'reversal'
  ) THEN
    -- Without a separate reversal event ID, a second amount is ambiguous.
    IF EXISTS (SELECT 1 FROM public.cpx_transactions WHERE trans_id = p_trans_id
      AND type = 'reversal' AND (cents <> p_cents OR user_id <> p_user_id)) THEN
      INSERT INTO public.cpx_postback_review (trans_id, user_id, event_type, cents, action)
        VALUES (p_trans_id, p_user_id, p_type, p_cents, p_action) ON CONFLICT DO NOTHING;
      RETURN 'review_required';
    END IF;
    RETURN 'already_processed';
  END IF;

  SELECT COUNT(*)
  INTO v_count
  FROM public.cpx_transactions
  WHERE trans_id = p_trans_id
    AND type IN ('complete', 'out', 'bonus');

  IF v_count = 0 THEN
    RETURN 'not_found';
  END IF;

  IF v_count <> 1 THEN
    RETURN 'ambiguous';
  END IF;

  SELECT id, user_id, type, cents, status
  INTO v_original
  FROM public.cpx_transactions
  WHERE trans_id = p_trans_id
    AND type IN ('complete', 'out', 'bonus')
  FOR UPDATE;

  IF v_original.user_id <> p_user_id THEN
    RETURN 'mismatch';
  END IF;

  IF p_type <> 'reversal'
     AND p_type <> v_original.type THEN
    RETURN 'mismatch';
  END IF;

  IF v_original.status = 2 THEN
    RETURN 'already_processed';
  END IF;

  IF v_original.status <> 1 THEN
    RETURN 'invalid';
  END IF;

  -- Afvis uventede beløb i stedet for
  -- at trække et forkert beløb.
  IF p_cents > v_original.cents THEN
    RETURN 'amount_exceeds_original';
  END IF;

  INSERT INTO public.cpx_transactions
    (user_id, trans_id, type, cents, status)
  VALUES
    (p_user_id, p_trans_id, 'reversal', p_cents, 1)
  ON CONFLICT (trans_id, type) DO NOTHING;

  GET DIAGNOSTICS v_inserted = ROW_COUNT;

  IF v_inserted = 0 THEN
    RETURN 'already_processed';
  END IF;

  UPDATE public.cpx_transactions
  SET status = 2
  WHERE id = v_original.id;

  -- Tillad negativ saldo.
  UPDATE public.profiles
  SET balance_cents =
    COALESCE(balance_cents, 0) - p_cents
  WHERE user_id = p_user_id;

  RETURN 'reversed:' || p_cents::text;
END;
$function$
;

REVOKE ALL ON FUNCTION public.apply_cpx_postback_v2(uuid,text,text,integer,text) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.apply_cpx_postback_v2(uuid,text,text,integer,text) TO service_role;

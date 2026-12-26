-- Customer self-service portal: verified-email enquiry history and authenticated support requests.
-- No customer receives access to the private website enquiry inbox or staff notes.

CREATE INDEX IF NOT EXISTS website_enquiries_customer_email_created_idx
  ON public.website_enquiries (lower(btrim(email)), created_at DESC);

CREATE INDEX IF NOT EXISTS platform_support_tickets_customer_activity_idx
  ON public.platform_support_tickets (user_id, last_activity_at DESC);

CREATE INDEX IF NOT EXISTS platform_support_ticket_messages_ticket_created_idx
  ON public.platform_support_ticket_messages (ticket_id, created_at ASC);

CREATE OR REPLACE FUNCTION public.website_customer_portal_data()
RETURNS jsonb
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path TO ''
AS $function$
DECLARE
  v_user_id uuid := auth.uid();
  v_email text;
  v_verified_at timestamptz;
  v_full_name text;
BEGIN
  IF v_user_id IS NULL THEN
    RAISE EXCEPTION 'Sign in to use the customer centre.';
  END IF;

  SELECT
    lower(btrim(u.email)),
    u.email_confirmed_at,
    nullif(btrim(coalesce(u.raw_user_meta_data ->> 'full_name', '')), '')
  INTO v_email, v_verified_at, v_full_name
  FROM auth.users AS u
  WHERE u.id = v_user_id;

  IF v_email IS NULL OR v_verified_at IS NULL THEN
    RAISE EXCEPTION 'Verify your email address before using the customer centre.';
  END IF;

  IF v_full_name IS NULL THEN
    v_full_name := split_part(v_email, '@', 1);
  END IF;

  RETURN jsonb_build_object(
    'profile', jsonb_build_object(
      'full_name', v_full_name,
      'email', v_email,
      'email_verified', true
    ),
    'enquiries', coalesce((
      SELECT jsonb_agg(
        jsonb_build_object(
          'id', e.id,
          'interest', e.interest,
          'message', e.message,
          'status', e.status,
          'submitted_at', e.created_at,
          'updated_at', e.updated_at
        )
        ORDER BY e.created_at DESC
      )
      FROM public.website_enquiries AS e
      WHERE lower(btrim(e.email)) = v_email
    ), '[]'::jsonb),
    'support_tickets', coalesce((
      SELECT jsonb_agg(
        jsonb_build_object(
          'id', t.id,
          'reference', t.reference,
          'category', t.category,
          'subject', t.subject,
          'description', t.description,
          'status', t.status,
          'priority', t.priority,
          'created_at', t.created_at,
          'updated_at', t.updated_at,
          'last_activity_at', t.last_activity_at,
          'messages', coalesce((
            SELECT jsonb_agg(
              jsonb_build_object(
                'author_role', m.author_role,
                'message', m.message,
                'created_at', m.created_at
              )
              ORDER BY m.created_at ASC
            )
            FROM public.platform_support_ticket_messages AS m
            WHERE m.ticket_id = t.id
          ), '[]'::jsonb)
        )
        ORDER BY t.last_activity_at DESC
      )
      FROM public.platform_support_tickets AS t
      WHERE t.user_id = v_user_id
    ), '[]'::jsonb)
  );
END;
$function$;

REVOKE ALL ON FUNCTION public.website_customer_portal_data() FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.website_customer_portal_data() TO authenticated;

COMMENT ON FUNCTION public.website_customer_portal_data() IS
  'Returns only the authenticated, email-verified customer own website enquiries and support tickets. Never returns internal enquiry notes, CRM fields or other customers data.';

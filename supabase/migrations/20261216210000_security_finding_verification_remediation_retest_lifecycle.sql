alter table public.security_desk_cases
  add column if not exists finding_source text not null default 'report_submission',
  add column if not exists finding_verification_status text not null default 'pending_review',
  add column if not exists verification_notes text,
  add column if not exists verified_by uuid,
  add column if not exists verified_at timestamptz,
  add column if not exists remediation_status text not null default 'not_started',
  add column if not exists remediation_notes text,
  add column if not exists remediation_recorded_by uuid,
  add column if not exists remediation_recorded_at timestamptz,
  add column if not exists retest_status text not null default 'not_tested',
  add column if not exists retest_notes text,
  add column if not exists retested_by uuid,
  add column if not exists retested_at timestamptz;

do $$
begin
  if not exists (select 1 from pg_constraint where conname = 'security_desk_cases_finding_source_check') then
    alter table public.security_desk_cases add constraint security_desk_cases_finding_source_check
      check (finding_source in ('report_submission','offline_pattern','online_ai','manual_review'));
  end if;
  if not exists (select 1 from pg_constraint where conname = 'security_desk_cases_finding_verification_check') then
    alter table public.security_desk_cases add constraint security_desk_cases_finding_verification_check
      check (finding_verification_status in ('pending_review','human_verified','not_a_finding'));
  end if;
  if not exists (select 1 from pg_constraint where conname = 'security_desk_cases_remediation_status_check') then
    alter table public.security_desk_cases add constraint security_desk_cases_remediation_status_check
      check (remediation_status in ('not_started','in_progress','implemented'));
  end if;
  if not exists (select 1 from pg_constraint where conname = 'security_desk_cases_retest_status_check') then
    alter table public.security_desk_cases add constraint security_desk_cases_retest_status_check
      check (retest_status in ('not_tested','passed','failed','inconclusive'));
  end if;
end $$;

comment on column public.security_desk_cases.finding_source is
  'Recorded origin of the submitted finding. AI and offline pattern sources are provisional and are not proof of a vulnerability.';
comment on column public.security_desk_cases.finding_verification_status is
  'Human review state. AI detections remain pending_review until an authorised developer records a decision.';
comment on column public.security_desk_cases.remediation_status is
  'Implementation state recorded by an authorised developer; an AI-proposed patch does not update this field.';
comment on column public.security_desk_cases.retest_status is
  'Independent post-remediation retest result recorded by an authorised developer.';

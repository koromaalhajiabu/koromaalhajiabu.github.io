-- Koroma Leone Tech Security Desk upgrade
-- Applied to Supabase project nclncqlgnxnijlumznnt on 2026-12-16.
-- This idempotent file mirrors the remote schema changes for reproducibility.
begin;

alter table public.security_desk_cases
  add column if not exists tracking_token_hash text;

do $$
begin
  if not exists (
    select 1 from pg_constraint
    where conname='security_desk_cases_tracking_token_hash_check'
      and conrelid='public.security_desk_cases'::regclass
  ) then
    alter table public.security_desk_cases
      add constraint security_desk_cases_tracking_token_hash_check
      check (tracking_token_hash is null or tracking_token_hash ~ '^[0-9a-f]{64}$');
  end if;
end $$;

create index if not exists security_desk_cases_tracking_lookup_idx
  on public.security_desk_cases(reference_code,tracking_token_hash)
  where tracking_token_hash is not null;

alter table public.security_desk_case_attachments
  add column if not exists scan_status text not null default 'quarantined',
  add column if not exists scan_engine text not null default '',
  add column if not exists scan_detail text not null default '',
  add column if not exists scanned_at timestamptz,
  add column if not exists review_status text not null default 'pending_review',
  add column if not exists reviewed_by uuid null references auth.users(id) on delete set null,
  add column if not exists reviewed_at timestamptz;

do $$
begin
  if not exists (
    select 1 from pg_constraint
    where conname='security_desk_case_attachments_scan_status_check'
      and conrelid='public.security_desk_case_attachments'::regclass
  ) then
    alter table public.security_desk_case_attachments
      add constraint security_desk_case_attachments_scan_status_check
      check (scan_status in ('quarantined','clean','malicious','error'));
  end if;
  if not exists (
    select 1 from pg_constraint
    where conname='security_desk_case_attachments_review_status_check'
      and conrelid='public.security_desk_case_attachments'::regclass
  ) then
    alter table public.security_desk_case_attachments
      add constraint security_desk_case_attachments_review_status_check
      check (review_status in ('pending_review','approved','rejected'));
  end if;
end $$;

alter table public.security_desk_notifications
  drop constraint if exists security_desk_notifications_notification_type_check;
alter table public.security_desk_notifications
  add constraint security_desk_notifications_notification_type_check
  check (notification_type in ('owner_alert','reporter_confirmation','reporter_status_update'));

alter table public.security_desk_case_events
  drop constraint if exists security_desk_case_events_event_type_check;
alter table public.security_desk_case_events
  add constraint security_desk_case_events_event_type_check
  check (event_type in (
    'submitted','status_changed','priority_changed','note_added','assigned',
    'staff_update','attachments_uploaded','attachment_scan_completed','attachment_review_completed'
  ));

create table if not exists public.security_desk_retention_runs (
  id uuid primary key default gen_random_uuid(),
  run_at timestamptz not null default now(),
  run_by uuid null references auth.users(id) on delete set null,
  actor_label text not null default 'Developer',
  evidence_files_deleted integer not null default 0 check (evidence_files_deleted >= 0),
  cases_deleted integer not null default 0 check (cases_deleted >= 0),
  error_count integer not null default 0 check (error_count >= 0),
  created_at timestamptz not null default now()
);

alter table public.security_desk_retention_runs enable row level security;
alter table public.security_desk_retention_runs force row level security;
revoke all on table public.security_desk_retention_runs from anon,authenticated;
grant all on table public.security_desk_retention_runs to service_role;

commit;

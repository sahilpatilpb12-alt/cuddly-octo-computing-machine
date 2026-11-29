-- Waipaar v1: run lifecycle jobs every 5 minutes (close quote windows, expire stale
-- requests, award reminders, day-7 checks). Quote inserts also check the deadline
-- themselves, so a late cron run can never let a quote in after the deadline.

do $$
begin
  if exists (select 1 from pg_available_extensions where name = 'pg_cron') then
    create extension if not exists pg_cron with schema pg_catalog;
    perform cron.schedule('waipaar-lifecycle', '*/5 * * * *', 'select private.run_scheduled_jobs()');
  else
    raise notice 'pg_cron not available: schedule private.run_scheduled_jobs() another way';
  end if;
end;
$$;

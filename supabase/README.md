# Waipaar database (Supabase)

The database layer for Waipaar v1: schema, Row Level Security, the 5-quote cap, contact masking, the request lifecycle and its notifications. The Lovable app is built on top of this. Lovable must not rewrite it.

## What's here

| File | What it does |
| --- | --- |
| `migrations/20261129000100_core_schema.sql` | 28 tables, enums, indexes |
| `migrations/20261129000200_access_helpers_and_rls.sql` | Access helpers (schema `private`) and 81 RLS policies |
| `migrations/20261129000300_business_logic.sql` | Guard triggers, atomic quote cap, masking, notifications, audit log, all RPCs |
| `migrations/20261129000400_storage.sql` | 4 storage buckets and their policies |
| `migrations/20261129000500_seed_settings_and_categories.sql` | Platform settings and 40 categories (5 featured starters) |
| `migrations/20261129000600_scheduled_jobs.sql` | pg_cron job every 5 minutes |
| `tests/security_and_lifecycle_test.sql` | 120 checks. Runs in a transaction and rolls back, so it's safe on the live project |
| `tests/concurrency_test.sh` | Two sellers race for the last spot; exactly one wins (local only) |
| `tests/run_local.sh` | Applies everything to a local Postgres and runs the tests |

## Live project

- Supabase project `waipaar`, ref `nhzkcwpltvtbrxxizzum`, region ca-central-1, API `https://nhzkcwpltvtbrxxizzum.supabase.co`.
- All 6 migrations applied on 2026-11-29. The full test file ran against it: 120/120 checks passed, rolled back, nothing kept.
- Supabase Security Advisor: no findings except the intended "security definer function callable" warnings for the 22 RPCs listed below.
- The app uses the publishable key (safe in the browser). The service-role key is never used by the app.

## Deploy (for a new project)

1. Apply the migrations in filename order to the Waipaar Supabase project, using the Supabase MCP, `supabase db push`, or the SQL editor.
2. Paste `tests/security_and_lifecycle_test.sql` into the SQL editor and run it. It must end with `checks_passed = 120`. It rolls back, so it leaves nothing behind.
3. Sign up in the app, then make yourself admin in the SQL editor:
   ```sql
   update public.profiles set role = 'admin' where email = '<your email>';
   ```
4. In **Auth settings**:
   - turn on email confirmation
   - connect an SMS provider (for example Twilio) for phone codes
   - keep the sign-up rate limits on (security rule 8 for sign-up is enforced there)
5. Run the Security Advisor. It will list the RPCs below as "security definer functions callable by authenticated". That's intended: each one checks who is calling before doing anything.

## Contract for the app (paste into Lovable project knowledge)

```
Backend rules for Waipaar (do not change):
- Connect to the existing Supabase project. Never create migrations that alter RLS policies,
  triggers or functions in schemas public/private. Ask before any schema change.
- Status never changes by updating a row. Use these RPCs (supabase.rpc):
  Buyer:  submit_request(p_request_id), cancel_request(p_request_id, p_reason),
          extend_deadline(p_request_id, p_hours: 24|48|72|168), award_quote(p_quote_id),
          mark_in_progress(p_request_id), complete_request(p_request_id, p_final_price)
  Seller: submit_seller_application(p_business_id), seller_feed(p_seller_id, p_limit, p_offset)
  Both:   start_conversation(p_request_id, p_seller_id), start_support_conversation(p_business_id),
          request_buyer_identity(p_request_id), deal_contacts(p_request_id)
  Staff:  approve_request, reject_request(p_request_id, p_reason), approve_seller,
          reject_seller(p_business_id, p_reason), at_risk_requests(), stage2_gate(),
          log_admin_action(p_action, p_entity_type, p_entity_id, p_details)
  Public: public_live_requests(p_category_slug, p_province, p_limit, p_offset), public_stats(), app_config()
- Create rows directly with insert: businesses, seller_profiles, seller_categories, seller_references,
  requests (always created as draft), request_files, quotes, quote_items, questions, messages,
  reviews, reports, saved_sellers, blocked_sellers, request_dismissals, notification_prefs.
- Show database error messages to the user in a toast; they are written for users.
- Buyer shown to sellers: always use request_buyer_identity().label ("A restaurant in Mississauga, ON").
- Completing a deal: prefill the final price with the awarded quote total; the user confirms or edits it.
- Storage paths (first folder decides access):
  request-files/{request_id}/..., message-files/{conversation_id}/...,
  seller-private/{business_id}/..., public-media/{business_id}/... (logos, covers, gallery).
  Serve private files with createSignedUrl(path, 300).
- Realtime is on for messages, notifications and quotes.
- Fill lat/lng on requests and seller_profiles from the postal code; radius matching needs them.
- Never show invented testimonials, reviews, counters or logos. public_stats() returns real numbers only.
```

## Decisions built in (from the open questions, 2026-11-29)

1. Status is `in_review` everywhere. "Pending review" is not used.
2. `rejected` is a request status. A buyer can edit a rejected request and resubmit it.
3. The 5th quote moves the request to `deciding`. "Full" is a UI label for `quote_count = 5`.
4. A withdrawn quote frees its spot only while the request is `live`.
5. `deciding` with no award for 14 days becomes `expired`. Buyers get reminders on day 3 and day 10.
6. `completed` requires a final price. If both sides report a price, the buyer's figure is used.

Smaller rules added while building. Each is a setting or easy to change:
- A buyer may award early, while the request is still `live`.
- One quote per seller per request. A seller who withdraws cannot quote again on that request.
- Requests can only be edited before they go live.
- New sellers (verified within the last 30 days) can send 10 quotes a day. Established sellers can send 50.
- A seller who changes their legal name or tax number loses the Verified badge until staff re-check them. They keep their access to requests in the meantime.
- Business owners are added automatically. Team invites (v1.1) are staff-only until then.

## Not built yet

- **Email, SMS and push delivery.** Every event already writes a row to `notifications`. Next step: a Database Webhook on `notifications` insert that calls an Edge Function. The function reads `notification_prefs`, the `sms_quiet_hours` and `sms_daily_limit_per_seller` settings, then sends through Resend, Twilio or Web Push.
- **Geocoding postal codes to lat/lng.** Until this exists, radius sellers fall back to matching their own province.
- **"View as" impersonation.** It needs a server function. Its use is logged today through `log_admin_action`.

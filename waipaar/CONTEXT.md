# Waipaar: context for AI agents

Last updated: 2026-11-29 (decisions dated 2026-11-28)

## Sources of truth

| Source | Role |
| --- | --- |
| [Platform Spec v1](https://claude.ai/artifact/MC9BdGGdyGwAmVvZggThG5) | Detailed spec for screens, data model and security rules. Wins over everything below it. |
| This file | Summary of the locked decisions plus rules for agents. |
| [90-day strategy](https://claude.ai/artifact/CX3f43XUQSg8ZhQS1u8f9Y) | Earlier strategy. Superseded wherever it conflicts with the spec: the model is now free, all categories, all of Canada. |

If this file and the spec disagree, do not guess. Flag it to Sahil. Conflicts found so far were settled on 2026-11-29; see [Decisions](#decisions-2026-11-29).

## What Waipaar is

A Canadian B2B buy-request marketplace.

1. A verified business posts what it wants to buy.
2. Approved sellers send sealed quotes. Each request takes at most 5 quotes.
3. The buyer compares the quotes on one page, chats in-platform and awards one seller.

The company is incorporated and owns waipaar.ca and waipaar.com.

## Founder and availability

- Sahil, solo founder, Brampton, Ontario. Waipaar is his main focus.
- Remote from India from about 2026-12-28 to late January 2027. India (IST, UTC+5:30) is 10.5 hours ahead of Toronto (EST). Toronto 9 am to 5 pm is 7:30 pm to 3:30 am in India. Plan approvals, alerts and anything time-sensitive with that in mind.

## Business model

**Stage 1 (now): free network.** Free for buyers and sellers. No billing code in v1. Build relationships and collect price data: every completed deal records the final price paid.

**Stage 2 (from about April 2027): managed orders.** On selected orders Waipaar becomes the seller. It collects a buyer deposit, pays the supplier and keeps a 10–20% margin. The spec plans invoices, deposits and seller payouts through Stripe.

**Later revenue ideas:** B2B payment terms, pooled buying, paid seller tiers, cross-border sourcing.

### Stage 2 gate (all four must be met)

The metric definitions below are proposals so the numbers can be computed. Sahil has not confirmed them.

| Metric | Target | Proposed definition |
| --- | --- | --- |
| Active verified sellers | 75+ | Seller status `approved`, `verified_at` set, and at least 1 quote sent in the last 30 days |
| Requests per month | 60+ | Requests that reached `live` in the calendar month. Concierge-posted requests count but are tagged separately. |
| Repeat buyers | 25%+ | Of buyer businesses with a `live` request in the last 90 days, the share with 2 or more |
| Deals with a known final price | 40+ | `deal_outcomes` rows with `completed = true` and `final_price` set |

The date is a target. The gate is the rule. If the gate is not met by April, Stage 2 waits.

## v1 platform decisions

- **Scope:** all categories, all of Canada. Sellers set a service area: a radius in km, one or more provinces, or nationwide.
- **Outreach focus:** the GTA and 5 starter categories: print, packaging, signage, uniforms, promo. The product stays open to everything. Live counters only show for regions where the numbers are real.
- **Accounts:** a buyer needs an account before a request goes live. Sellers are approved manually by an admin and see no requests until then.
- **Messaging:** in-platform chat. Contact details are masked until award.
- **Seller profiles:** public profiles, a searchable directory, and SEO pages for each category × province.
- **Notifications:** email, SMS and in-app/browser push. Users choose channels per event. SMS is limited to the high-value events in the spec's matrix, respects quiet hours (9 pm to 8 am local) and is capped at 3 per day per seller.
- **Roles:** Visitor, Buyer, Seller (pending or approved), Ops staff, Super admin. One business can both buy and sell, with a Buying/Selling switch in the header.

## Request lifecycle

```mermaid
stateDiagram-v2
    state "In review" as in_review
    state "In progress" as in_progress
    [*] --> Draft
    Draft --> in_review: buyer submits
    in_review --> Live: ops approves
    in_review --> Rejected: ops rejects
    Live --> Deciding: 5th quote lands (Full), or quote window ends with 1+ quotes
    Live --> Expired: quote window ends with 0 quotes
    Deciding --> Awarded: buyer awards one quote
    Awarded --> in_progress
    in_progress --> Completed: final price recorded
    Draft --> Cancelled
    in_review --> Cancelled
    Live --> Cancelled
    Deciding --> Cancelled
```

- Database enum values: `draft`, `in_review`, `live`, `deciding`, `awarded`, `in_progress`, `completed`, `rejected`, `expired`, `cancelled`.
- **Full** is a UI label for a request at the quote cap, not a separate status.
- Status chips use the same names and colours everywhere.

## Security rules (non-negotiable)

These come from the spec. They are enforced in Postgres with Row Level Security and triggers, never only by hiding things in the UI.

1. A seller can read a request only if they match it (category and service area), are approved, and the request is `live`, or they have already quoted on it.
2. A seller can read only their own quotes. No query, API call or page may return another seller's quote.
3. A buyer can read only their own requests and the quotes on them.
4. Buyer name and contact go to a seller only if `show_identity` is true or that seller's quote was awarded.
5. A quote insert is rejected in the database once `quote_count` reaches 5, the deadline has passed, or the request is not `live`. This must also stop two sellers taking the last spot at the same moment.
6. Request files sit in a private storage bucket and are served through short-lived signed URLs, only to users allowed by rule 1 or 3.
7. Only admin and ops roles can approve, suspend or edit other users' data. Every such action writes to `audit_log`.
8. Sign-up, posting, quoting and messaging are rate-limited.

### How to implement them (rules for agents)

- **Quote cap:** enforce it atomically in the database, for example a `BEFORE INSERT` trigger on `quotes` that runs `UPDATE requests SET quote_count = quote_count + 1 WHERE id = NEW.request_id AND status = 'live' AND quote_count < 5 AND quote_deadline > now()` and raises an error if no row was updated. Never count quotes in the client.
- **Views:** every view over protected tables must be created `WITH (security_invoker = true)`. A default view bypasses RLS and leaks sealed quotes.
- **`SECURITY DEFINER` functions:** avoid them. Where one is unavoidable, set `search_path`, check `auth.uid()` and the role inside it, and revoke `EXECUTE` from `anon`.
- **Masking:** mask phone numbers, emails, URLs and social handles in a database trigger on insert. Keep the raw text in a table only admins and ops can read, for moderation.
- **Tests:** every RLS policy gets a test that logs in as Seller A and tries to read Seller B's quote, a buyer's hidden identity and another buyer's files. Each attempt must fail.
- **Service-role key:** never in client code or the Lovable frontend.

## Design rules

- Calm, modern, fintech look. Deep ink navy for text, one accent colour for primary buttons, green only for Verified and Completed, amber for closing soon, red only for errors.
- Mobile-first and installable as a web app (PWA). Bottom tab bar on mobile, sidebar on desktop.
- Skeleton loaders, bottom sheets for confirmations, toasts with Undo, swipe in the seller feed.
- WCAG 2.1 AA: contrast, 44 px tap targets, full keyboard navigation, alt text.
- All UI text stored for translation from day 1 (French before any Quebec marketing).
- **Never show invented testimonials, reviews, counters, logos or results.** Seed and demo data stay in development only.

## Tech stack and where things live

| Layer | Tool | Status |
| --- | --- | --- |
| Screens | Lovable (design system built in step 1) | Claude Design step skipped on 2026-11-29 to move faster |
| App build | Lovable project [Waipaar](https://lovable.dev/projects/3e18c0e9-dfd6-4fa1-a693-cfaa5486f419) | In progress. Preview: https://id-preview--3e18c0e9-dfd6-4fa1-a693-cfaa5486f419.lovable.app |
| Database | Supabase project `waipaar` (ref `nhzkcwpltvtbrxxizzum`), region ca-central-1 (Canada), Sahil's own org | Live since 2026-11-29. All 6 migrations applied; 120/120 checks pass on the live project. |
| Database, RLS, lifecycle rules | Claude Code, in `supabase/` in this repo | Source of truth for the schema. See `supabase/README.md`. |
| Code hosting | GitHub, connected from day 1 | The Lovable app repo is separate from this one. Add its link here when it exists. |
| Order and payment features | Claude Code | Stage 2 |

This repository (`cuddly-octo-computing-machine`) is Sahil's general workspace. It holds context, planning files and the Supabase database layer, not the Lovable app code.

**Database ownership rule:** the schema, RLS policies, triggers and RPCs in `supabase/migrations` are the source of truth. The Lovable app talks to the Supabase project through its public URL and publishable key only. It is deliberately not linked through Lovable's Supabase integration, so Lovable cannot change the schema. It must not generate migrations that change them. Every schema change goes through a new migration here, and the tests must pass first.

## Build phases (from the spec)

1. **Design (days 1–2):** home, post-request wizard, compare quotes, seller feed, quote builder, admin overview. Approve before building.
2. **MVP (weeks 1–3):** sign-up and business profiles, seller application and approval, category tree (about 40 seeded), post wizard, matching, seller feed, quote builder with the cap, compare and award, chat with masking, email notifications, day-7 check with final price, admin Overview/Approvals/Requests/Users, legal pages, all security rules.
3. **v1.1 (weeks 4–6):** SMS and push, reviews, public directory and profiles, live requests board, SEO pages, at-risk "Find sellers" nudge, price data page, reports, team members.
4. **Stage 2 (from about April 2027):** managed orders, Stripe invoices and deposits, seller payouts, paid seller tiers, French.

## Decisions (2026-11-29)

Sahil approved the proposed defaults. They are built into the database.

1. **Status name:** `in_review` everywhere. "Pending review" is not used.
2. **Rejected:** a real status. A buyer can edit a rejected request and resubmit it.
3. **Full:** the 5th quote moves the request to `deciding`. "Full" is a UI label for `quote_count = 5`.
4. **Withdrawn quotes:** a withdrawal frees the spot only while the request is `live`.
5. **No award:** `deciding` for 14 days becomes `expired`. Buyers get reminders on day 3 and day 10.
6. **Final price:** required to mark a deal `completed`, prefilled with the awarded quote total. If both sides report a price, the buyer's figure is used.

Smaller rules added during the build are listed in `supabase/README.md`. They include: a buyer may award early, one quote per seller per request, and new sellers can send 10 quotes a day.

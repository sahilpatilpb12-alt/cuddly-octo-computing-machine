-- Waipaar v1: platform settings (editable by admin) and the starter category tree.
-- No sample users, requests, reviews or counters: those must come from real activity.

insert into public.settings (key, value, description) values
  ('quote_cap', '5', 'Maximum quotes per request'),
  ('quote_windows_hours', '[24, 48, 72, 168]', 'Quote window options shown to buyers'),
  ('default_quote_window_hours', '72', 'Default quote window'),
  ('new_buyer_open_request_limit', '3', 'Open requests a buyer may have until their first award'),
  ('requests_per_day_limit', '10', 'Requests a business may submit per 24 hours'),
  ('new_seller_daily_quote_limit', '10', 'Quotes per 24 hours for sellers verified in the last new_seller_days'),
  ('seller_daily_quote_limit', '50', 'Quotes per 24 hours for established sellers'),
  ('new_seller_days', '30', 'How long a seller counts as new'),
  ('messages_per_5min_limit', '30', 'Chat messages per user per 5 minutes'),
  ('deciding_expiry_days', '14', 'Days in Deciding with no award before the request expires'),
  ('review_window_days', '14', 'Days after award when reviews open even if not marked completed'),
  ('max_request_files', '10', 'Files per request'),
  ('max_seller_categories', '10', 'Categories a seller can list'),
  ('max_upload_mb', '20', 'Largest upload in MB'),
  ('strike_suspend_threshold', '2', 'Upheld reports before automatic suspension'),
  ('at_risk_min_quotes', '3', 'Live requests under this many quotes can be at risk'),
  ('at_risk_time_left_pct', '25', 'At risk when less than this % of the quote window is left'),
  ('sms_quiet_hours', '{"start": "21:00", "end": "08:00"}', 'No SMS between these local times'),
  ('sms_daily_limit_per_seller', '3', 'SMS per seller per day'),
  ('masking_replacement', '"[contact hidden until awarded]"', 'Text shown in place of masked contact details'),
  ('masking_patterns', jsonb_build_array(
      '[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}',
      '(https?://|www\.)[^[:space:]]+',
      '\m[a-z0-9-]+\.(com|ca|net|org|io|co|biz|info|shop|store|online|site|app)\M(/[^[:space:]]*)?',
      '(\+?1[ .-]?)?\(?[0-9]{3}\)?[ .-]?[0-9]{3}[ .-]?[0-9]{4}',
      '([0-9][ .-]){9,}[0-9]',
      '@[a-z0-9_][a-z0-9_.]{1,29}'
    ), 'Case-insensitive regexes for emails, URLs, domains, phone numbers and social handles'),
  ('review_flag_words', '[]', 'Words that send a review to moderation')
on conflict (key) do nothing;

-- ---------------------------------------------------------------------------
-- Categories: 10 starter top-level groups (5 featured) + 5 subcategories each
-- for the featured ones = 40 categories.
-- ---------------------------------------------------------------------------
insert into public.categories (name, slug, icon, featured, sort_order, description, spec_fields) values
  ('Printing', 'printing', 'printer', true, 10,
   'Business cards, flyers, booklets, labels and large-format print.',
   '[{"key":"size","label":"Finished size","type":"text"},
     {"key":"stock","label":"Paper or stock","type":"text"},
     {"key":"colours","label":"Colours","type":"select","options":["Black only","Full colour (CMYK)","Spot colour (Pantone)"]},
     {"key":"sides","label":"Sides","type":"select","options":["Single-sided","Double-sided"]},
     {"key":"finishing","label":"Finishing","type":"text"}]'),
  ('Packaging', 'packaging', 'package', true, 20,
   'Boxes, bags, food packaging, mailers and custom printed packaging.',
   '[{"key":"dimensions","label":"Size (L x W x H)","type":"text"},
     {"key":"material","label":"Material","type":"select","options":["Corrugated","Kraft paper","Paperboard","Poly / plastic","Compostable","Other"]},
     {"key":"print_colours","label":"Print colours","type":"select","options":["No print","1 colour","2 colours","Full colour (CMYK)"]}]'),
  ('Signage', 'signage', 'signpost', true, 30,
   'Indoor and outdoor signs, vehicle wraps, banners and window graphics.',
   '[{"key":"dimensions","label":"Size (W x H)","type":"text"},
     {"key":"placement","label":"Indoor or outdoor","type":"select","options":["Indoor","Outdoor"]},
     {"key":"material","label":"Material","type":"text"},
     {"key":"installation","label":"Installation needed","type":"boolean"}]'),
  ('Uniforms & workwear', 'uniforms', 'shirt', true, 40,
   'Embroidered and printed apparel, safety wear, hospitality and medical uniforms.',
   '[{"key":"sizes","label":"Sizes and quantities","type":"text"},
     {"key":"logo_placement","label":"Logo placement","type":"select","options":["Left chest","Back","Sleeve","Multiple"]},
     {"key":"decoration","label":"Decoration","type":"select","options":["Embroidery","Screen print","Heat transfer","None"]},
     {"key":"garment_colour","label":"Garment colour","type":"text"}]'),
  ('Promotional products', 'promo', 'gift', true, 50,
   'Branded drinkware, giveaways, corporate gifts, bags and stationery.',
   '[{"key":"item","label":"Item","type":"text"},
     {"key":"imprint_colours","label":"Imprint colours","type":"select","options":["1 colour","2 colours","Full colour"]},
     {"key":"decoration","label":"Decoration","type":"select","options":["Print","Engrave","Embroider","Deboss"]},
     {"key":"individual_packaging","label":"Individually packaged","type":"boolean"}]'),
  ('Office supplies', 'office-supplies', 'paperclip', false, 60, 'Paper, stationery, toner and desk supplies.', '[]'),
  ('Furniture & fixtures', 'furniture-fixtures', 'armchair', false, 70, 'Office, retail and restaurant furniture and fixtures.', '[]'),
  ('Cleaning & janitorial', 'cleaning-janitorial', 'spray-can', false, 80, 'Cleaning chemicals, paper products and janitorial supplies.', '[]'),
  ('Food service supplies', 'food-service-supplies', 'utensils', false, 90, 'Disposables, smallwares and kitchen supplies.', '[]'),
  ('Building materials', 'building-materials', 'brick-wall', false, 100, 'Lumber, drywall, hardware and site supplies.', '[]'),
  ('Industrial & MRO', 'industrial-mro', 'wrench', false, 110, 'Maintenance, repair and operations supplies.', '[]'),
  ('Electrical & lighting', 'electrical-lighting', 'lightbulb', false, 120, 'Fixtures, LED retrofits, wire and electrical supplies.', '[]'),
  ('IT & electronics', 'it-electronics', 'monitor', false, 130, 'Computers, POS hardware, networking and accessories.', '[]'),
  ('Marketing & creative services', 'marketing-creative', 'palette', false, 140, 'Design, photography, video and marketing services.', '[]'),
  ('Logistics & freight', 'logistics-freight', 'truck', false, 150, 'Courier, freight, warehousing and fulfilment.', '[]')
on conflict (slug) do nothing;

insert into public.categories (parent_id, name, slug, sort_order)
select p.id, v.name, v.slug, v.sort_order
from (values
  ('printing', 'Business cards', 'business-cards', 1),
  ('printing', 'Flyers & brochures', 'flyers-brochures', 2),
  ('printing', 'Booklets & catalogues', 'booklets-catalogues', 3),
  ('printing', 'Labels & stickers', 'labels-stickers', 4),
  ('printing', 'Large-format printing', 'large-format-printing', 5),
  ('packaging', 'Boxes & cartons', 'boxes-cartons', 1),
  ('packaging', 'Bags', 'bags', 2),
  ('packaging', 'Food & takeout packaging', 'food-takeout-packaging', 3),
  ('packaging', 'Mailers & shipping supplies', 'mailers-shipping-supplies', 4),
  ('packaging', 'Custom printed packaging', 'custom-printed-packaging', 5),
  ('signage', 'Indoor signs', 'indoor-signs', 1),
  ('signage', 'Outdoor & pylon signs', 'outdoor-pylon-signs', 2),
  ('signage', 'Vehicle wraps & graphics', 'vehicle-wraps', 3),
  ('signage', 'Banners & displays', 'banners-displays', 4),
  ('signage', 'Window graphics', 'window-graphics', 5),
  ('uniforms', 'Embroidered apparel', 'embroidered-apparel', 1),
  ('uniforms', 'Screen-printed apparel', 'screen-printed-apparel', 2),
  ('uniforms', 'Safety & hi-vis wear', 'safety-hi-vis', 3),
  ('uniforms', 'Chef & hospitality uniforms', 'hospitality-uniforms', 4),
  ('uniforms', 'Medical scrubs', 'medical-scrubs', 5),
  ('promo', 'Branded drinkware', 'branded-drinkware', 1),
  ('promo', 'Trade show giveaways', 'trade-show-giveaways', 2),
  ('promo', 'Corporate gifts', 'corporate-gifts', 3),
  ('promo', 'Branded bags & totes', 'branded-bags-totes', 4),
  ('promo', 'Pens & stationery', 'pens-stationery', 5)
) as v(parent_slug, name, slug, sort_order)
join public.categories p on p.slug = v.parent_slug
on conflict (slug) do nothing;

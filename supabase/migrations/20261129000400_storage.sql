-- Waipaar v1: storage buckets and policies (security rule 6).
--
-- Path conventions (first folder decides access):
--   request-files   {request_id}/{uuid}-{filename}       private, signed URLs only
--   message-files   {conversation_id}/{uuid}-{filename}  private, signed URLs only
--   seller-private  {business_id}/{uuid}-{filename}      private (certificates, verification docs)
--   public-media    {business_id}/{uuid}-{filename}      public (logos, covers, gallery)
--
-- Serve private files with createSignedUrl(path, 300): 5-minute links.

insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
values
  ('request-files', 'request-files', false, 20971520, array[
    'image/jpeg', 'image/png', 'image/webp', 'image/heic', 'application/pdf',
    'application/msword', 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
    'application/vnd.ms-excel', 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
    'text/csv', 'application/postscript', 'application/illustrator']),
  ('message-files', 'message-files', false, 20971520, array[
    'image/jpeg', 'image/png', 'image/webp', 'image/heic', 'application/pdf',
    'application/msword', 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
    'application/vnd.ms-excel', 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
    'text/csv', 'application/postscript', 'application/illustrator']),
  ('seller-private', 'seller-private', false, 20971520, array[
    'image/jpeg', 'image/png', 'image/webp', 'image/heic', 'application/pdf']),
  ('public-media', 'public-media', true, 10485760, array[
    'image/jpeg', 'image/png', 'image/webp'])
on conflict (id) do update
  set public = excluded.public,
      file_size_limit = excluded.file_size_limit,
      allowed_mime_types = excluded.allowed_mime_types;

-- request-files: readable by whoever may read the request (buyer, staff, matched/quoted sellers).
create policy "request files: read" on storage.objects for select to authenticated
  using (bucket_id = 'request-files'
         and private.can_read_request(private.try_uuid((storage.foldername(name))[1])));
create policy "request files: upload" on storage.objects for insert to authenticated
  with check (bucket_id = 'request-files'
              and private.can_upload_request_file(private.try_uuid((storage.foldername(name))[1])));
create policy "request files: replace" on storage.objects for update to authenticated
  using (bucket_id = 'request-files'
         and private.can_upload_request_file(private.try_uuid((storage.foldername(name))[1])))
  with check (bucket_id = 'request-files'
              and private.can_upload_request_file(private.try_uuid((storage.foldername(name))[1])));
create policy "request files: delete" on storage.objects for delete to authenticated
  using (bucket_id = 'request-files'
         and private.can_upload_request_file(private.try_uuid((storage.foldername(name))[1])));

-- message-files: conversation participants + staff.
create policy "message files: read" on storage.objects for select to authenticated
  using (bucket_id = 'message-files'
         and (private.is_conversation_participant(private.try_uuid((storage.foldername(name))[1]))
              or private.is_staff()));
create policy "message files: upload" on storage.objects for insert to authenticated
  with check (bucket_id = 'message-files'
              and (private.is_conversation_participant(private.try_uuid((storage.foldername(name))[1]))
                   or private.is_staff()));

-- seller-private: that seller's members + staff.
create policy "seller private: read" on storage.objects for select to authenticated
  using (bucket_id = 'seller-private'
         and (private.is_member(private.try_uuid((storage.foldername(name))[1])) or private.is_staff()));
create policy "seller private: upload" on storage.objects for insert to authenticated
  with check (bucket_id = 'seller-private'
              and private.is_member(private.try_uuid((storage.foldername(name))[1])));
create policy "seller private: delete" on storage.objects for delete to authenticated
  using (bucket_id = 'seller-private'
         and private.is_member(private.try_uuid((storage.foldername(name))[1])));

-- public-media: anyone reads, members of the business write.
create policy "public media: read" on storage.objects for select to anon, authenticated
  using (bucket_id = 'public-media');
create policy "public media: upload" on storage.objects for insert to authenticated
  with check (bucket_id = 'public-media'
              and private.is_member(private.try_uuid((storage.foldername(name))[1])));
create policy "public media: replace" on storage.objects for update to authenticated
  using (bucket_id = 'public-media'
         and private.is_member(private.try_uuid((storage.foldername(name))[1])))
  with check (bucket_id = 'public-media'
              and private.is_member(private.try_uuid((storage.foldername(name))[1])));
create policy "public media: delete" on storage.objects for delete to authenticated
  using (bucket_id = 'public-media'
         and private.is_member(private.try_uuid((storage.foldername(name))[1])));

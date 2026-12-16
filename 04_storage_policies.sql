-- =====================================================================
-- KP devFOUND : 04_storage_policies.sql
-- สร้าง Bucket และกำหนดสิทธิ์อัปโหลด/เรียกดูไฟล์ใน Supabase Storage
-- รันหลัง 03_rls_policies.sql
--
-- โครงสร้างชื่อไฟล์: <user_id>/<ชื่อไฟล์สุ่ม>  (โฟลเดอร์แรกต้องเป็น uid ของผู้อัปโหลด)
-- Bucket ส่วนตัว (private) ทั้งหมด ยกเว้น school-logo ที่ต้องแสดงในหน้าเข้าสู่ระบบ
-- =====================================================================

insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types) values
  ('lost-item-images',  'lost-item-images',  false, 5242880, array['image/jpeg','image/png','image/webp']),
  ('found-item-images', 'found-item-images', false, 5242880, array['image/jpeg','image/png','image/webp']),
  ('claim-evidence',    'claim-evidence',    false, 5242880, array['image/jpeg','image/png','image/webp','application/pdf']),
  ('handover-evidence', 'handover-evidence', false, 5242880, array['image/jpeg','image/png','image/webp','application/pdf']),
  ('school-logo',       'school-logo',       true,  2097152, array['image/png','image/jpeg','image/webp'])
on conflict (id) do update
  set public = excluded.public,
      file_size_limit = excluded.file_size_limit,
      allowed_mime_types = excluded.allowed_mime_types;

-- ล้าง policy เดิม (รันซ้ำได้)
drop policy if exists kp_item_images_select   on storage.objects;
drop policy if exists kp_item_images_insert   on storage.objects;
drop policy if exists kp_item_images_delete   on storage.objects;
drop policy if exists kp_evidence_select      on storage.objects;
drop policy if exists kp_claim_evidence_insert on storage.objects;
drop policy if exists kp_handover_evidence_insert on storage.objects;
drop policy if exists kp_evidence_delete      on storage.objects;
drop policy if exists kp_logo_select          on storage.objects;
drop policy if exists kp_logo_insert          on storage.objects;
drop policy if exists kp_logo_update          on storage.objects;
drop policy if exists kp_logo_delete          on storage.objects;

-- ---------- รูปสิ่งของ (ของหาย / ของที่พบ) ----------
create policy kp_item_images_select on storage.objects for select to authenticated
  using (bucket_id in ('lost-item-images','found-item-images') and public.is_active_user());

create policy kp_item_images_insert on storage.objects for insert to authenticated
  with check (bucket_id in ('lost-item-images','found-item-images')
              and public.is_active_user()
              and (storage.foldername(name))[1] = auth.uid()::text);

create policy kp_item_images_delete on storage.objects for delete to authenticated
  using (bucket_id in ('lost-item-images','found-item-images')
         and ((storage.foldername(name))[1] = auth.uid()::text or public.has_perm('items.manage')));

-- ---------- หลักฐานคำร้อง / หลักฐานการส่งมอบ ----------
-- อ่านได้เมื่อ: เป็นเจ้าของโฟลเดอร์ หรือมีสิทธิ์ตามความสัมพันธ์ของไฟล์แนบ (ดู storage_can_read)
create policy kp_evidence_select on storage.objects for select to authenticated
  using (bucket_id in ('claim-evidence','handover-evidence') and public.storage_can_read(bucket_id, name));

create policy kp_claim_evidence_insert on storage.objects for insert to authenticated
  with check (bucket_id = 'claim-evidence'
              and public.is_active_user()
              and (storage.foldername(name))[1] = auth.uid()::text);

create policy kp_handover_evidence_insert on storage.objects for insert to authenticated
  with check (bucket_id = 'handover-evidence'
              and public.has_perm('handover.manage')
              and (storage.foldername(name))[1] = auth.uid()::text);

-- ลบได้เฉพาะไฟล์ของตนที่ยังไม่ถูกผูกกับรายการ หรือ Admin
create policy kp_evidence_delete on storage.objects for delete to authenticated
  using (bucket_id in ('claim-evidence','handover-evidence')
         and (public.is_admin()
              or ((storage.foldername(name))[1] = auth.uid()::text
                  and not exists (select 1 from public.attachments a where a.bucket = bucket_id and a.path = name))));

-- ---------- โลโก้โรงเรียน (เปิดอ่านสาธารณะ / Admin เท่านั้นที่เปลี่ยนได้) ----------
create policy kp_logo_select on storage.objects for select to public
  using (bucket_id = 'school-logo');
create policy kp_logo_insert on storage.objects for insert to authenticated
  with check (bucket_id = 'school-logo' and public.is_admin());
create policy kp_logo_update on storage.objects for update to authenticated
  using (bucket_id = 'school-logo' and public.is_admin())
  with check (bucket_id = 'school-logo' and public.is_admin());
create policy kp_logo_delete on storage.objects for delete to authenticated
  using (bucket_id = 'school-logo' and public.is_admin());

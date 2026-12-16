-- =====================================================================
-- KP devFOUND : 03_rls_policies.sql
-- เปิด Row Level Security + กำหนดสิทธิ์ตามบทบาท
-- หลักการ: ผู้ใช้ไม่มีสิทธิ์เขียนตารางสำคัญโดยตรง ต้องผ่านฟังก์ชัน RPC (02_functions.sql)
-- เท่านั้น เพื่อให้ตรวจสิทธิ์/บันทึกประวัติ/แจ้งเตือนที่ฝั่งฐานข้อมูลเสมอ
-- รันหลัง 02_functions.sql
-- =====================================================================

-- ---------- 1. เปิด RLS ทุกตาราง ----------
alter table public.profiles            enable row level security;
alter table public.student_profiles    enable row level security;
alter table public.staff_profiles      enable row level security;
alter table public.item_categories     enable row level security;
alter table public.lost_items          enable row level security;
alter table public.lost_item_private   enable row level security;
alter table public.found_items         enable row level security;
alter table public.found_item_private  enable row level security;
alter table public.attachments         enable row level security;
alter table public.claims              enable row level security;
alter table public.claim_events        enable row level security;
alter table public.handovers           enable row level security;
alter table public.notifications       enable row level security;
alter table public.activity_logs       enable row level security;
alter table public.import_export_logs  enable row level security;
alter table public.system_settings     enable row level security;
alter table public.user_permissions    enable row level security;
alter table public.auth_attempts       enable row level security;   -- ไม่มี policy = ผู้ใช้เข้าถึงไม่ได้ (Edge Function ใช้ service role)

-- ---------- 2. ถอนสิทธิ์ทั้งหมดก่อน แล้วให้เฉพาะที่จำเป็น ----------
revoke all on all tables    in schema public from anon, authenticated;
revoke all on all sequences in schema public from anon, authenticated;

grant select on public.profiles, public.item_categories, public.lost_items, public.lost_item_private,
                public.found_items, public.found_item_private, public.attachments, public.claims,
                public.claim_events, public.handovers, public.activity_logs, public.user_permissions
  to authenticated;
-- ซ่อนคอลัมน์ hash/รหัสลับ: ให้อ่านได้เฉพาะคอลัมน์ที่ไม่ละเอียดอ่อน
grant select (user_id, student_id, classroom, pin_set_at, created_at) on public.student_profiles to authenticated;
grant select (user_id, position, department, secret_set_at, created_at) on public.staff_profiles to authenticated;

grant delete on public.lost_items, public.found_items to authenticated;                     -- ลบผ่าน RLS
grant insert, update, delete on public.item_categories to authenticated;                    -- เฉพาะ Admin ผ่าน policy
grant insert, delete on public.attachments to authenticated;                                -- โลโก้ (Admin) / ลบไฟล์ของตน
grant insert, delete on public.user_permissions to authenticated;
grant select, update (is_read), delete on public.notifications to authenticated;
grant select, insert on public.import_export_logs to authenticated;
grant select on public.system_settings to anon;                                             -- เฉพาะแถว is_public
grant select, insert, update, delete on public.system_settings to authenticated;

-- ---------- 3. Policies ----------

-- profiles : อ่านได้เฉพาะของตนเอง หรือ Admin อ่านทั้งหมด (เขียนผ่าน Edge Function เท่านั้น)
drop policy if exists profiles_select_self  on public.profiles;
drop policy if exists profiles_select_admin on public.profiles;
create policy profiles_select_self  on public.profiles for select to authenticated using (id = auth.uid());
create policy profiles_select_admin on public.profiles for select to authenticated using (public.is_admin());

drop policy if exists student_profiles_select on public.student_profiles;
create policy student_profiles_select on public.student_profiles for select to authenticated
  using (user_id = auth.uid() or public.is_admin());

drop policy if exists staff_profiles_select on public.staff_profiles;
create policy staff_profiles_select on public.staff_profiles for select to authenticated
  using (user_id = auth.uid() or public.is_admin());

-- item_categories : ผู้ใช้ที่ใช้งานได้อ่านได้ / Admin จัดการ
drop policy if exists categories_select on public.item_categories;
drop policy if exists categories_admin_insert on public.item_categories;
drop policy if exists categories_admin_update on public.item_categories;
drop policy if exists categories_admin_delete on public.item_categories;
create policy categories_select       on public.item_categories for select to authenticated using (public.is_active_user());
create policy categories_admin_insert on public.item_categories for insert to authenticated with check (public.is_admin());
create policy categories_admin_update on public.item_categories for update to authenticated using (public.is_admin()) with check (public.is_admin());
create policy categories_admin_delete on public.item_categories for delete to authenticated using (public.is_admin());

-- lost_items : ผู้ใช้ที่ใช้งานได้ดูได้ (รายการที่ปิดแล้วเห็นเฉพาะเจ้าของ/เจ้าหน้าที่) / เพิ่ม-แก้ไขผ่าน RPC / ลบตามสิทธิ์
drop policy if exists lost_items_select on public.lost_items;
drop policy if exists lost_items_delete on public.lost_items;
create policy lost_items_select on public.lost_items for select to authenticated
  using (public.is_active_user() and (status <> 'closed' or reporter_id = auth.uid() or public.can_view_all()));
create policy lost_items_delete on public.lost_items for delete to authenticated
  using (public.has_perm('items.manage') or (reporter_id = auth.uid() and status = 'open' and public.is_active_user()));

drop policy if exists lost_private_select on public.lost_item_private;
create policy lost_private_select on public.lost_item_private for select to authenticated
  using (public.is_staff_ops() or exists (select 1 from public.lost_items li where li.id = item_id and li.reporter_id = auth.uid()));

-- found_items
drop policy if exists found_items_select on public.found_items;
drop policy if exists found_items_delete on public.found_items;
create policy found_items_select on public.found_items for select to authenticated
  using (public.is_active_user() and (status <> 'closed' or finder_id = auth.uid() or public.can_view_all()));
create policy found_items_delete on public.found_items for delete to authenticated
  using (public.has_perm('items.manage') or (finder_id = auth.uid() and status = 'open' and public.is_active_user()));

drop policy if exists found_private_select on public.found_item_private;
create policy found_private_select on public.found_item_private for select to authenticated
  using (public.is_staff_ops() or exists (select 1 from public.found_items fi where fi.id = item_id and fi.finder_id = auth.uid()));

-- attachments
drop policy if exists attachments_select on public.attachments;
drop policy if exists attachments_insert_logo on public.attachments;
drop policy if exists attachments_delete on public.attachments;
create policy attachments_select on public.attachments for select to authenticated
  using (public.can_access_attachment(owner_type, owner_id, bucket, uploaded_by));
create policy attachments_insert_logo on public.attachments for insert to authenticated
  with check (public.is_admin() and owner_type = 'school_logo' and bucket = 'school-logo' and uploaded_by = auth.uid());
create policy attachments_delete on public.attachments for delete to authenticated
  using (public.has_perm('items.manage') or (uploaded_by = auth.uid() and owner_type in ('lost_item','found_item')));

-- claims : ผู้ยื่น / ผู้ตรวจสอบ / ผู้ส่งมอบ / ผู้บริหาร (อ่านอย่างเดียว) — เขียนผ่าน RPC เท่านั้น
drop policy if exists claims_select on public.claims;
create policy claims_select on public.claims for select to authenticated
  using (public.is_active_user() and (
           claimant_id = auth.uid()
        or public.has_perm('claims.review') or public.has_perm('handover.manage')
        or public.current_app_role() = 'executive'));

drop policy if exists claim_events_select on public.claim_events;
create policy claim_events_select on public.claim_events for select to authenticated
  using (exists (select 1 from public.claims c where c.id = claim_id));   -- ใช้ RLS ของ claims ซ้อนอีกชั้น

-- handovers
drop policy if exists handovers_select on public.handovers;
create policy handovers_select on public.handovers for select to authenticated
  using (public.is_active_user() and (
           handed_by = auth.uid() or public.can_view_all()
        or exists (select 1 from public.claims c where c.id = claim_id and c.claimant_id = auth.uid())));

-- notifications : เฉพาะของตนเอง
drop policy if exists notifications_select on public.notifications;
drop policy if exists notifications_update on public.notifications;
drop policy if exists notifications_delete on public.notifications;
create policy notifications_select on public.notifications for select to authenticated using (user_id = auth.uid() and public.is_active_user());
create policy notifications_update on public.notifications for update to authenticated using (user_id = auth.uid()) with check (user_id = auth.uid());
create policy notifications_delete on public.notifications for delete to authenticated using (user_id = auth.uid());

-- activity_logs : Admin อ่านทั้งหมด / ผู้ใช้อ่านเฉพาะของตนเอง (เขียนผ่านฟังก์ชันภายในเท่านั้น)
drop policy if exists activity_logs_select on public.activity_logs;
create policy activity_logs_select on public.activity_logs for select to authenticated
  using (public.is_admin() or actor_id = auth.uid());

-- import_export_logs
drop policy if exists ie_logs_select on public.import_export_logs;
drop policy if exists ie_logs_insert on public.import_export_logs;
create policy ie_logs_select on public.import_export_logs for select to authenticated
  using (public.is_admin() or actor_id = auth.uid());
create policy ie_logs_insert on public.import_export_logs for insert to authenticated
  with check (actor_id = auth.uid() and public.current_app_role() in ('admin','teacher','executive'));

-- system_settings : แถว is_public อ่านได้ทุกคน (หน้าเข้าสู่ระบบ) / ที่เหลือผู้ใช้ที่ใช้งานได้อ่านได้ / Admin แก้ไข
drop policy if exists settings_select_public on public.system_settings;
drop policy if exists settings_select_auth   on public.system_settings;
drop policy if exists settings_admin_insert  on public.system_settings;
drop policy if exists settings_admin_update  on public.system_settings;
drop policy if exists settings_admin_delete  on public.system_settings;
create policy settings_select_public on public.system_settings for select to anon using (is_public);
create policy settings_select_auth   on public.system_settings for select to authenticated using (is_public or public.is_active_user());
create policy settings_admin_insert  on public.system_settings for insert to authenticated with check (public.is_admin());
create policy settings_admin_update  on public.system_settings for update to authenticated using (public.is_admin()) with check (public.is_admin());
create policy settings_admin_delete  on public.system_settings for delete to authenticated using (public.is_admin());

-- user_permissions : Admin กำหนดสิทธิ์ให้ "ครู" เท่านั้น
drop policy if exists perms_select on public.user_permissions;
drop policy if exists perms_admin_insert on public.user_permissions;
drop policy if exists perms_admin_delete on public.user_permissions;
create policy perms_select on public.user_permissions for select to authenticated using (user_id = auth.uid() or public.is_admin());
create policy perms_admin_insert on public.user_permissions for insert to authenticated
  with check (public.is_admin() and exists (select 1 from public.profiles p where p.id = user_id and p.role = 'teacher'));
create policy perms_admin_delete on public.user_permissions for delete to authenticated using (public.is_admin());

-- =====================================================================
-- KP devFOUND : 02_functions.sql
-- ฟังก์ชันตรวจสิทธิ์ + ฟังก์ชัน RPC ที่ทำงานฝั่งฐานข้อมูล (SECURITY DEFINER)
-- งานสำคัญ (อนุมัติ/ส่งมอบ/แจ้งเตือน/ประวัติ) ทำที่นี่ ไม่ใช่ในเบราว์เซอร์
-- รันหลัง 01_schema.sql
-- =====================================================================

-- ---------------------------------------------------------------------
-- A. ฟังก์ชันตรวจสิทธิ์
-- ---------------------------------------------------------------------

-- ตรวจสอบสิทธิ์ของผู้ใช้ที่ระบุ (ใช้ภายใน)
create or replace function public._user_has_perm(p_uid uuid, p_perm text)
returns boolean language sql stable security definer set search_path = public as $$
  select exists (
    select 1 from public.profiles pr
    where pr.id = p_uid and pr.status = 'active' and (
      pr.role = 'admin'
      or (pr.role = 'teacher' and (
            exists (select 1 from public.user_permissions up where up.user_id = pr.id and up.permission = p_perm)
         or exists (select 1 from public.system_settings s
                    where s.key = 'teacher_default_permissions'
                      and jsonb_typeof(s.value) = 'array'
                      and s.value @> to_jsonb(p_perm))))
      or (pr.role = 'executive' and p_perm = 'reports.view')
    )
  )
$$;

create or replace function public.current_app_role()
returns text language sql stable security definer set search_path = public as $$
  select role from public.profiles where id = auth.uid() and status = 'active'
$$;

create or replace function public.is_active_user()
returns boolean language sql stable security definer set search_path = public as $$
  select exists (select 1 from public.profiles where id = auth.uid() and status = 'active')
$$;

create or replace function public.is_admin()
returns boolean language sql stable security definer set search_path = public as $$
  select coalesce(public.current_app_role() = 'admin', false)
$$;

create or replace function public.has_perm(p_perm text)
returns boolean language sql stable security definer set search_path = public as $$
  select public._user_has_perm(auth.uid(), p_perm)
$$;

-- เจ้าหน้าที่ที่ทำงานด้านสิ่งของ/คำร้อง/ส่งมอบ
create or replace function public.is_staff_ops()
returns boolean language sql stable security definer set search_path = public as $$
  select public.has_perm('items.manage') or public.has_perm('claims.review') or public.has_perm('handover.manage')
$$;

-- ผู้ที่มองเห็นข้อมูลภาพรวมทั้งระบบ (รวมรายการที่ปิดแล้ว)
create or replace function public.can_view_all()
returns boolean language sql stable security definer set search_path = public as $$
  select coalesce(public.current_app_role() in ('admin','executive'), false) or public.is_staff_ops()
$$;

create or replace function public.my_permissions()
returns text[] language sql stable security definer set search_path = public as $$
  select coalesce(array_agg(p order by p), '{}'::text[])
  from unnest(array['items.manage','claims.review','handover.manage','reports.view']) as p
  where public._user_has_perm(auth.uid(), p)
$$;

-- ---------------------------------------------------------------------
-- B. บันทึกประวัติการใช้งาน (ตัดคีย์ที่ละเอียดอ่อนออกเสมอ)
-- ---------------------------------------------------------------------
create or replace function public._sanitize(j jsonb)
returns jsonb language plpgsql immutable as $$
declare k text; r jsonb := '{}'::jsonb;
begin
  if j is null or jsonb_typeof(j) <> 'object' then return '{}'::jsonb; end if;
  for k in select jsonb_object_keys(j) loop
    if k !~* '(pin|pass|secret|token|code|hash|salt)' then
      r := r || jsonb_build_object(k, j -> k);
    end if;
  end loop;
  return r;
end $$;

create or replace function public._log(p_action text, p_entity text, p_entity_id text, p_details jsonb)
returns void language plpgsql security definer set search_path = public as $$
declare v_name text; v_role text;
begin
  select full_name, role into v_name, v_role from public.profiles where id = auth.uid();
  insert into public.activity_logs(actor_id, actor_name, actor_role, action, entity_type, entity_id, details)
  values (auth.uid(), v_name, v_role, p_action, p_entity, p_entity_id, public._sanitize(p_details));
end $$;

-- ทริกเกอร์บันทึกกิจกรรมอัตโนมัติ (เพิ่ม/แก้ไข/ลบ)  args: (ชื่อคอลัมน์คีย์, ชื่อคอลัมน์ป้ายกำกับ)
create or replace function public._audit()
returns trigger language plpgsql security definer set search_path = public as $$
declare
  v_pk text := coalesce(TG_ARGV[0], 'id');
  v_label text := TG_ARGV[1];
  v_old jsonb; v_new jsonb; v_id text; v_details jsonb := '{}'::jsonb;
  k text; v_changed text[] := '{}';
begin
  if TG_OP = 'DELETE' then
    v_old := to_jsonb(OLD); v_id := v_old ->> v_pk;
    v_details := jsonb_build_object('label', v_old ->> v_label);
  elsif TG_OP = 'INSERT' then
    v_new := to_jsonb(NEW); v_id := v_new ->> v_pk;
    v_details := jsonb_build_object('label', v_new ->> v_label);
  else
    v_old := to_jsonb(OLD); v_new := to_jsonb(NEW); v_id := v_new ->> v_pk;
    for k in select jsonb_object_keys(v_new) loop
      if k <> 'updated_at' and (v_new -> k) is distinct from (v_old -> k) then
        v_changed := v_changed || k;
      end if;
    end loop;
    if array_length(v_changed, 1) is null then return NEW; end if;   -- ไม่มีการเปลี่ยนแปลงจริง
    v_details := jsonb_build_object('label', v_new ->> v_label, 'changed', to_jsonb(v_changed));
    if 'status' = any(v_changed) then
      v_details := v_details || jsonb_build_object('from', v_old ->> 'status', 'to', v_new ->> 'status');
    end if;
  end if;
  perform public._log(TG_TABLE_NAME || '.' || lower(TG_OP), TG_TABLE_NAME, v_id, v_details);
  return coalesce(NEW, OLD);
end $$;

drop trigger if exists trg_audit_lost_items on public.lost_items;
create trigger trg_audit_lost_items after insert or update or delete on public.lost_items
  for each row execute function public._audit('id', 'item_name');
drop trigger if exists trg_audit_found_items on public.found_items;
create trigger trg_audit_found_items after insert or update or delete on public.found_items
  for each row execute function public._audit('id', 'item_name');
drop trigger if exists trg_audit_categories on public.item_categories;
create trigger trg_audit_categories after insert or update or delete on public.item_categories
  for each row execute function public._audit('id', 'name');
drop trigger if exists trg_audit_permissions on public.user_permissions;
create trigger trg_audit_permissions after insert or delete on public.user_permissions
  for each row execute function public._audit('id', 'permission');
drop trigger if exists trg_audit_settings on public.system_settings;
create trigger trg_audit_settings after insert or update or delete on public.system_settings
  for each row execute function public._audit('key', 'key');

-- เหตุการณ์ที่ฝั่งเบราว์เซอร์ขอให้บันทึกได้ (จำกัดเฉพาะรายการที่อนุญาต)
create or replace function public.log_client_event(p_action text, p_entity_type text default null,
                                                   p_entity_id text default null, p_details jsonb default '{}'::jsonb)
returns void language plpgsql security definer set search_path = public as $$
begin
  if not public.is_active_user() then raise exception 'ไม่มีสิทธิ์ใช้งาน'; end if;
  if p_action not in ('auth.logout','data.export','data.import','report.export') then
    raise exception 'ประเภทกิจกรรมไม่ได้รับอนุญาต';
  end if;
  perform public._log(p_action, p_entity_type, p_entity_id, p_details);
end $$;

-- ---------------------------------------------------------------------
-- C. การแจ้งเตือน
-- ---------------------------------------------------------------------
create or replace function public._notify_on(p_key text)
returns boolean language sql stable security definer set search_path = public as $$
  select coalesce((select (value ->> p_key)::boolean from public.system_settings where key = 'notifications'), true)
$$;

create or replace function public._notify(p_user uuid, p_type text, p_title text, p_body text, p_kind text, p_id uuid)
returns void language plpgsql security definer set search_path = public as $$
begin
  if p_user is null or p_user = auth.uid() then return; end if;
  if not public._notify_on(p_type) then return; end if;
  insert into public.notifications(user_id, type, title, body, link_kind, link_id)
  values (p_user, p_type, p_title, p_body, p_kind, p_id);
end $$;

create or replace function public._notify_perm(p_perm text, p_type text, p_title text, p_body text, p_kind text, p_id uuid)
returns void language plpgsql security definer set search_path = public as $$
declare r record;
begin
  for r in select id from public.profiles
           where status = 'active' and role in ('admin','teacher') and public._user_has_perm(id, p_perm)
  loop
    perform public._notify(r.id, p_type, p_title, p_body, p_kind, p_id);
  end loop;
end $$;

-- ---------------------------------------------------------------------
-- D. ไฟล์แนบ
-- ---------------------------------------------------------------------
create or replace function public._register_attachments(p_owner_type text, p_owner_id uuid, p_bucket text, p_atts jsonb)
returns void language plpgsql security definer set search_path = public as $$
declare
  a jsonb; v_uid uuid := auth.uid(); v_count integer; v_max integer := 8;
begin
  if p_atts is null or jsonb_typeof(p_atts) <> 'array' or jsonb_array_length(p_atts) = 0 then return; end if;
  if jsonb_array_length(p_atts) > v_max then raise exception 'แนบไฟล์ได้ไม่เกิน % ไฟล์', v_max; end if;
  for a in select * from jsonb_array_elements(p_atts) loop
    if coalesce(a ->> 'path', '') = '' or left(a ->> 'path', length(v_uid::text) + 1) <> v_uid::text || '/' then
      raise exception 'เส้นทางไฟล์แนบไม่ถูกต้อง';
    end if;
    insert into public.attachments(owner_type, owner_id, bucket, path, file_name, mime_type, size_bytes, uploaded_by)
    values (p_owner_type, p_owner_id, p_bucket, a ->> 'path',
            left(coalesce(nullif(a ->> 'file_name', ''), 'file'), 255),
            a ->> 'mime_type', nullif(a ->> 'size_bytes', '')::bigint, v_uid)
    on conflict (bucket, path) do nothing;
  end loop;
  select count(*) into v_count from public.attachments where owner_type = p_owner_type and owner_id = p_owner_id;
  if v_count > v_max then raise exception 'แนบไฟล์ได้ไม่เกิน % ไฟล์ต่อรายการ', v_max; end if;
end $$;

-- ตรวจสิทธิ์การเปิดดูไฟล์แนบ
create or replace function public.can_access_attachment(p_owner_type text, p_owner_id uuid, p_bucket text, p_uploaded_by uuid)
returns boolean language sql stable security definer set search_path = public as $$
  select case
    when p_bucket = 'school-logo' then true
    when not public.is_active_user() then false
    when p_uploaded_by = auth.uid() then true
    when p_owner_type in ('lost_item','found_item') then true
    when p_owner_type = 'claim' then
      public.has_perm('claims.review') or public.has_perm('handover.manage')
      or exists (select 1 from public.claims c where c.id = p_owner_id and c.claimant_id = auth.uid())
    when p_owner_type = 'handover' then
      public.has_perm('handover.manage')
      or exists (select 1 from public.handovers h join public.claims c on c.id = h.claim_id
                 where h.id = p_owner_id and c.claimant_id = auth.uid())
    else false
  end
$$;

-- ใช้ใน Storage Policy: อ่านไฟล์ได้เมื่อเป็นเจ้าของโฟลเดอร์ หรือมีสิทธิ์ตามไฟล์แนบที่ลงทะเบียนแล้ว
create or replace function public.storage_can_read(p_bucket text, p_name text)
returns boolean language sql stable security definer set search_path = public as $$
  select case
    when p_bucket = 'school-logo' then true
    when not public.is_active_user() then false
    when (string_to_array(p_name, '/'))[1] = auth.uid()::text then true
    else exists (select 1 from public.attachments a
                 where a.bucket = p_bucket and a.path = p_name
                   and public.can_access_attachment(a.owner_type, a.owner_id, a.bucket, a.uploaded_by))
  end
$$;

-- ---------------------------------------------------------------------
-- E. แจ้งสิ่งของสูญหาย (โมดูลแยกจากของที่พบ)
-- ---------------------------------------------------------------------
create or replace function public.save_lost_item(p_id uuid, p_data jsonb, p_attachments jsonb default '[]'::jsonb)
returns uuid language plpgsql security definer set search_path = public as $$
declare
  v_uid uuid := auth.uid();
  v_id uuid;
  v_row public.lost_items%rowtype;
  v_cat uuid; v_other boolean; v_catother text;
  v_date date; v_time time;
  v_today date := (now() at time zone 'Asia/Bangkok')::date;
begin
  if public.current_app_role() is null then raise exception 'บัญชีนี้ไม่มีสิทธิ์ใช้งาน'; end if;
  if p_data is null or jsonb_typeof(p_data) <> 'object' then raise exception 'ข้อมูลไม่ถูกต้อง'; end if;
  if nullif(btrim(p_data ->> 'item_name'), '') is null then raise exception 'กรุณากรอกชื่อสิ่งของ'; end if;
  if nullif(btrim(p_data ->> 'lost_location'), '') is null then raise exception 'กรุณากรอกสถานที่ที่คาดว่าสูญหาย'; end if;
  if nullif(btrim(p_data ->> 'reporter_name'), '') is null then raise exception 'กรุณากรอกชื่อผู้แจ้ง'; end if;
  if nullif(btrim(p_data ->> 'contact'), '') is null then raise exception 'กรุณากรอกช่องทางติดต่อ'; end if;
  begin v_date := (p_data ->> 'lost_date')::date;
  exception when others then raise exception 'วันที่สูญหายไม่ถูกต้อง'; end;
  if v_date is null then raise exception 'กรุณาระบุวันที่สูญหาย'; end if;
  if v_date > v_today then raise exception 'วันที่สูญหายต้องไม่เป็นวันในอนาคต'; end if;
  begin v_time := nullif(p_data ->> 'lost_time', '')::time;
  exception when others then raise exception 'เวลาไม่ถูกต้อง'; end;
  begin v_cat := nullif(p_data ->> 'category_id', '')::uuid;
  exception when others then raise exception 'ประเภทสิ่งของไม่ถูกต้อง'; end;
  if v_cat is null then raise exception 'กรุณาเลือกประเภทสิ่งของ'; end if;
  select is_other into v_other from public.item_categories where id = v_cat;
  if not found then raise exception 'ไม่พบประเภทสิ่งของที่เลือก'; end if;
  v_catother := nullif(btrim(p_data ->> 'category_other'), '');
  if v_other and v_catother is null then raise exception 'กรุณาระบุประเภทสิ่งของ (อื่น ๆ)'; end if;

  if p_id is null then
    insert into public.lost_items(item_name, category_id, category_other, description, color, distinctive_features,
                                  lost_date, lost_time, lost_location, reporter_id, reporter_name)
    values (btrim(p_data ->> 'item_name'), v_cat, case when v_other then v_catother end,
            nullif(btrim(p_data ->> 'description'), ''), nullif(btrim(p_data ->> 'color'), ''),
            nullif(btrim(p_data ->> 'distinctive_features'), ''),
            v_date, v_time, btrim(p_data ->> 'lost_location'), v_uid, btrim(p_data ->> 'reporter_name'))
    returning id into v_id;
  else
    select * into v_row from public.lost_items where id = p_id for update;
    if not found then raise exception 'ไม่พบรายการที่ต้องการแก้ไข'; end if;
    if not (public.has_perm('items.manage') or (v_row.reporter_id = v_uid and v_row.status = 'open')) then
      raise exception 'ไม่มีสิทธิ์แก้ไขรายการนี้';
    end if;
    update public.lost_items set
      item_name = btrim(p_data ->> 'item_name'), category_id = v_cat,
      category_other = case when v_other then v_catother end,
      description = nullif(btrim(p_data ->> 'description'), ''), color = nullif(btrim(p_data ->> 'color'), ''),
      distinctive_features = nullif(btrim(p_data ->> 'distinctive_features'), ''),
      lost_date = v_date, lost_time = v_time, lost_location = btrim(p_data ->> 'lost_location'),
      reporter_name = btrim(p_data ->> 'reporter_name')
    where id = p_id;
    v_id := p_id;
  end if;

  insert into public.lost_item_private(item_id, reporter_ref, contact, notes)
  values (v_id, nullif(btrim(p_data ->> 'reporter_ref'), ''), btrim(p_data ->> 'contact'), nullif(btrim(p_data ->> 'notes'), ''))
  on conflict (item_id) do update
    set reporter_ref = excluded.reporter_ref, contact = excluded.contact, notes = excluded.notes;

  perform public._register_attachments('lost_item', v_id, 'lost-item-images', coalesce(p_attachments, '[]'::jsonb));
  return v_id;
end $$;

-- ---------------------------------------------------------------------
-- F. แจ้งสิ่งของที่พบ (โมดูลแยกจากของหาย)
-- ---------------------------------------------------------------------
create or replace function public.save_found_item(p_id uuid, p_data jsonb, p_attachments jsonb default '[]'::jsonb)
returns uuid language plpgsql security definer set search_path = public as $$
declare
  v_uid uuid := auth.uid();
  v_id uuid;
  v_row public.found_items%rowtype;
  v_cat uuid; v_other boolean; v_catother text;
  v_date date; v_time time;
  v_today date := (now() at time zone 'Asia/Bangkok')::date;
begin
  if public.current_app_role() is null then raise exception 'บัญชีนี้ไม่มีสิทธิ์ใช้งาน'; end if;
  if p_data is null or jsonb_typeof(p_data) <> 'object' then raise exception 'ข้อมูลไม่ถูกต้อง'; end if;
  if nullif(btrim(p_data ->> 'item_name'), '') is null then raise exception 'กรุณากรอกชื่อสิ่งของที่พบ'; end if;
  if nullif(btrim(p_data ->> 'found_location'), '') is null then raise exception 'กรุณากรอกสถานที่ที่พบ'; end if;
  if nullif(btrim(p_data ->> 'storage_location'), '') is null then raise exception 'กรุณากรอกสถานที่เก็บรักษาสิ่งของ'; end if;
  if nullif(btrim(p_data ->> 'finder_name'), '') is null then raise exception 'กรุณากรอกชื่อผู้พบ'; end if;
  if nullif(btrim(p_data ->> 'contact'), '') is null then raise exception 'กรุณากรอกช่องทางติดต่อ'; end if;
  begin v_date := (p_data ->> 'found_date')::date;
  exception when others then raise exception 'วันที่พบไม่ถูกต้อง'; end;
  if v_date is null then raise exception 'กรุณาระบุวันที่พบ'; end if;
  if v_date > v_today then raise exception 'วันที่พบต้องไม่เป็นวันในอนาคต'; end if;
  begin v_time := nullif(p_data ->> 'found_time', '')::time;
  exception when others then raise exception 'เวลาไม่ถูกต้อง'; end;
  begin v_cat := nullif(p_data ->> 'category_id', '')::uuid;
  exception when others then raise exception 'ประเภทสิ่งของไม่ถูกต้อง'; end;
  if v_cat is null then raise exception 'กรุณาเลือกประเภทสิ่งของ'; end if;
  select is_other into v_other from public.item_categories where id = v_cat;
  if not found then raise exception 'ไม่พบประเภทสิ่งของที่เลือก'; end if;
  v_catother := nullif(btrim(p_data ->> 'category_other'), '');
  if v_other and v_catother is null then raise exception 'กรุณาระบุประเภทสิ่งของ (อื่น ๆ)'; end if;

  if p_id is null then
    insert into public.found_items(item_name, category_id, category_other, description, color, distinctive_features,
                                   found_date, found_time, found_location, finder_id, finder_name)
    values (btrim(p_data ->> 'item_name'), v_cat, case when v_other then v_catother end,
            nullif(btrim(p_data ->> 'description'), ''), nullif(btrim(p_data ->> 'color'), ''),
            nullif(btrim(p_data ->> 'distinctive_features'), ''),
            v_date, v_time, btrim(p_data ->> 'found_location'), v_uid, btrim(p_data ->> 'finder_name'))
    returning id into v_id;
  else
    select * into v_row from public.found_items where id = p_id for update;
    if not found then raise exception 'ไม่พบรายการที่ต้องการแก้ไข'; end if;
    if not (public.has_perm('items.manage') or (v_row.finder_id = v_uid and v_row.status = 'open')) then
      raise exception 'ไม่มีสิทธิ์แก้ไขรายการนี้';
    end if;
    update public.found_items set
      item_name = btrim(p_data ->> 'item_name'), category_id = v_cat,
      category_other = case when v_other then v_catother end,
      description = nullif(btrim(p_data ->> 'description'), ''), color = nullif(btrim(p_data ->> 'color'), ''),
      distinctive_features = nullif(btrim(p_data ->> 'distinctive_features'), ''),
      found_date = v_date, found_time = v_time, found_location = btrim(p_data ->> 'found_location'),
      finder_name = btrim(p_data ->> 'finder_name')
    where id = p_id;
    v_id := p_id;
  end if;

  insert into public.found_item_private(item_id, finder_ref, contact, storage_location, notes)
  values (v_id, nullif(btrim(p_data ->> 'finder_ref'), ''), btrim(p_data ->> 'contact'),
          btrim(p_data ->> 'storage_location'), nullif(btrim(p_data ->> 'notes'), ''))
  on conflict (item_id) do update
    set finder_ref = excluded.finder_ref, contact = excluded.contact,
        storage_location = excluded.storage_location, notes = excluded.notes;

  perform public._register_attachments('found_item', v_id, 'found-item-images', coalesce(p_attachments, '[]'::jsonb));
  return v_id;
end $$;

-- ---------------------------------------------------------------------
-- G. เปลี่ยนสถานะรายการ (ปิดรายการ / เปิดรายการอีกครั้ง) โดยเจ้าหน้าที่
-- ---------------------------------------------------------------------
create or replace function public.set_item_status(p_kind text, p_id uuid, p_status text, p_reason text default null)
returns void language plpgsql security definer set search_path = public as $$
declare v_old text; v_owner uuid; v_name text;
begin
  if not public.has_perm('items.manage') then raise exception 'ไม่มีสิทธิ์เปลี่ยนสถานะรายการ'; end if;
  if p_status not in ('open','closed') then raise exception 'สถานะที่ขอเปลี่ยนไม่ถูกต้อง'; end if;
  if p_status = 'closed' and nullif(btrim(coalesce(p_reason, '')), '') is null then
    raise exception 'กรุณาระบุเหตุผลในการปิดรายการ';
  end if;
  if p_kind = 'lost' then
    select status, reporter_id, item_name into v_old, v_owner, v_name from public.lost_items where id = p_id for update;
  elsif p_kind = 'found' then
    select status, finder_id, item_name into v_old, v_owner, v_name from public.found_items where id = p_id for update;
  else
    raise exception 'ชนิดรายการไม่ถูกต้อง';
  end if;
  if v_old is null then raise exception 'ไม่พบรายการ'; end if;
  if v_old = 'returned' then raise exception 'รายการที่ส่งคืนสำเร็จแล้วไม่สามารถเปลี่ยนสถานะได้'; end if;
  if p_status = 'closed' and p_kind = 'found' and exists
     (select 1 from public.claims where found_item_id = p_id and status in ('pending','approved')) then
    raise exception 'ไม่สามารถปิดรายการที่ยังมีคำร้องรอดำเนินการ';
  end if;
  if p_status = 'open' and v_old <> 'closed' then raise exception 'รายการนี้ไม่ได้ถูกปิด'; end if;

  if p_kind = 'lost' then
    update public.lost_items set status = p_status,
      closed_reason = case when p_status = 'closed' then btrim(p_reason) end where id = p_id;
  else
    update public.found_items set status = p_status,
      closed_reason = case when p_status = 'closed' then btrim(p_reason) end where id = p_id;
  end if;
  perform public._notify(v_owner, 'item_status',
    case when p_status = 'closed' then 'รายการถูกปิด' else 'รายการถูกเปิดอีกครั้ง' end,
    v_name || case when p_status = 'closed' then ' — ' || btrim(p_reason) else '' end, p_kind, p_id);
end $$;

-- ---------------------------------------------------------------------
-- H. คำร้องขอรับสิ่งของคืน
-- ---------------------------------------------------------------------
create or replace function public.submit_claim(p_found_item_id uuid, p_lost_item_id uuid, p_reason text, p_details text,
                                               p_contact text, p_claimant_ref text default null,
                                               p_attachments jsonb default '[]'::jsonb)
returns uuid language plpgsql security definer set search_path = public as $$
declare
  v_uid uuid := auth.uid();
  v_prof public.profiles%rowtype;
  v_item public.found_items%rowtype;
  v_id uuid; v_active integer; v_max integer; v_req boolean;
begin
  select * into v_prof from public.profiles where id = v_uid and status = 'active';
  if not found then raise exception 'บัญชีนี้ไม่มีสิทธิ์ใช้งาน'; end if;
  select * into v_item from public.found_items where id = p_found_item_id for update;
  if not found then raise exception 'ไม่พบรายการสิ่งของที่พบ'; end if;
  if v_item.status not in ('open','in_review') then raise exception 'รายการนี้ไม่เปิดรับคำร้องแล้ว'; end if;
  if v_item.finder_id = v_uid then raise exception 'ไม่สามารถยื่นคำร้องขอรับสิ่งของที่ตนเองเป็นผู้แจ้งว่าพบ'; end if;
  if nullif(btrim(coalesce(p_reason, '')), '') is null then raise exception 'กรุณาระบุเหตุผลในการขอรับสิ่งของ'; end if;
  if nullif(btrim(coalesce(p_contact, '')), '') is null then raise exception 'กรุณากรอกช่องทางติดต่อ'; end if;
  if p_lost_item_id is not null and not exists
     (select 1 from public.lost_items where id = p_lost_item_id and reporter_id = v_uid) then
    raise exception 'รายการแจ้งของหายที่เลือกไม่ใช่ของท่าน';
  end if;
  if exists (select 1 from public.claims where found_item_id = p_found_item_id and claimant_id = v_uid
             and status in ('pending','approved')) then
    raise exception 'ท่านมีคำร้องของสิ่งของชิ้นนี้ที่ยังดำเนินการอยู่';
  end if;
  select coalesce((value ->> 'max_active_claims_per_user')::int, 3),
         coalesce((value ->> 'require_claim_evidence')::boolean, false)
    into v_max, v_req from public.system_settings where key = 'general';
  v_max := coalesce(v_max, 3); v_req := coalesce(v_req, false);
  select count(*) into v_active from public.claims where claimant_id = v_uid and status in ('pending','approved');
  if v_active >= v_max then raise exception 'ท่านมีคำร้องที่ดำเนินการอยู่ครบ % คำร้องแล้ว', v_max; end if;
  if v_req and (p_attachments is null or jsonb_typeof(p_attachments) <> 'array' or jsonb_array_length(p_attachments) = 0) then
    raise exception 'กรุณาแนบหลักฐานประกอบคำร้อง';
  end if;

  insert into public.claims(found_item_id, lost_item_id, claimant_id, claimant_name, claimant_ref, contact, reason, details)
  values (p_found_item_id, p_lost_item_id, v_uid, v_prof.full_name, nullif(btrim(coalesce(p_claimant_ref, '')), ''),
          btrim(p_contact), btrim(p_reason), nullif(btrim(coalesce(p_details, '')), ''))
  returning id into v_id;

  insert into public.claim_events(claim_id, action, actor_id, actor_name) values (v_id, 'submitted', v_uid, v_prof.full_name);
  update public.found_items set status = 'in_review' where id = p_found_item_id and status = 'open';
  perform public._register_attachments('claim', v_id, 'claim-evidence', coalesce(p_attachments, '[]'::jsonb));
  perform public._log('claim.submit', 'claims', v_id::text, jsonb_build_object('item', v_item.item_name));
  perform public._notify_perm('claims.review', 'claim_new', 'มีคำร้องขอรับสิ่งของใหม่',
                              v_prof.full_name || ' ขอรับ ' || v_item.item_name, 'claim', v_id);
  perform public._notify(v_item.finder_id, 'claim_new', 'มีผู้ยื่นคำร้องขอรับสิ่งของที่ท่านแจ้งว่าพบ',
                         v_item.item_name, 'found', p_found_item_id);
  return v_id;
end $$;

create or replace function public.review_claim(p_claim_id uuid, p_decision text, p_note text default null)
returns void language plpgsql security definer set search_path = public as $$
declare
  v_uid uuid := auth.uid();
  v_c public.claims%rowtype;
  v_name text; v_item text;
begin
  if not public.has_perm('claims.review') then raise exception 'ไม่มีสิทธิ์ตรวจสอบคำร้อง'; end if;
  if p_decision not in ('approve','reject') then raise exception 'การตัดสินใจไม่ถูกต้อง'; end if;
  select * into v_c from public.claims where id = p_claim_id for update;
  if not found then raise exception 'ไม่พบคำร้อง'; end if;
  if v_c.claimant_id = v_uid then raise exception 'ไม่สามารถอนุมัติหรือปฏิเสธคำร้องของตนเองได้'; end if;
  if v_c.status <> 'pending' then raise exception 'คำร้องนี้ไม่ได้อยู่ในสถานะรอตรวจสอบ'; end if;
  if p_decision = 'reject' and nullif(btrim(coalesce(p_note, '')), '') is null then
    raise exception 'กรุณาระบุเหตุผลที่ปฏิเสธ';
  end if;
  select full_name into v_name from public.profiles where id = v_uid;
  select item_name into v_item from public.found_items where id = v_c.found_item_id;

  if p_decision = 'approve' then
    if exists (select 1 from public.claims where found_item_id = v_c.found_item_id and status = 'approved') then
      raise exception 'สิ่งของชิ้นนี้มีคำร้องที่ได้รับอนุมัติแล้ว';
    end if;
    update public.claims set status = 'approved', reviewed_by = v_uid, reviewed_at = now(),
           review_note = nullif(btrim(coalesce(p_note, '')), '') where id = p_claim_id;
    insert into public.claim_events(claim_id, action, actor_id, actor_name, note)
    values (p_claim_id, 'approved', v_uid, v_name, nullif(btrim(coalesce(p_note, '')), ''));
    perform public._log('claim.approve', 'claims', p_claim_id::text, jsonb_build_object('item', v_item));
    perform public._notify(v_c.claimant_id, 'claim_approved', 'คำร้องได้รับอนุมัติ',
                           v_item || coalesce(' — ' || nullif(btrim(coalesce(p_note, '')), ''), ''), 'claim', p_claim_id);
    perform public._notify_perm('handover.manage', 'claim_approved', 'มีคำร้องรอส่งมอบสิ่งของ', v_item, 'claim', p_claim_id);
  else
    update public.claims set status = 'rejected', reviewed_by = v_uid, reviewed_at = now(),
           review_note = btrim(p_note) where id = p_claim_id;
    insert into public.claim_events(claim_id, action, actor_id, actor_name, note)
    values (p_claim_id, 'rejected', v_uid, v_name, btrim(p_note));
    if not exists (select 1 from public.claims where found_item_id = v_c.found_item_id and status in ('pending','approved')) then
      update public.found_items set status = 'open' where id = v_c.found_item_id and status = 'in_review';
    end if;
    perform public._log('claim.reject', 'claims', p_claim_id::text, jsonb_build_object('item', v_item));
    perform public._notify(v_c.claimant_id, 'claim_rejected', 'คำร้องถูกปฏิเสธ', v_item || ' — ' || btrim(p_note), 'claim', p_claim_id);
  end if;
end $$;

create or replace function public.cancel_claim(p_claim_id uuid)
returns void language plpgsql security definer set search_path = public as $$
declare v_uid uuid := auth.uid(); v_c public.claims%rowtype; v_name text; v_item text;
begin
  select * into v_c from public.claims where id = p_claim_id for update;
  if not found then raise exception 'ไม่พบคำร้อง'; end if;
  if v_c.claimant_id <> v_uid then raise exception 'ยกเลิกได้เฉพาะคำร้องของตนเอง'; end if;
  if v_c.status not in ('pending','approved') then raise exception 'คำร้องนี้ไม่สามารถยกเลิกได้'; end if;
  select full_name into v_name from public.profiles where id = v_uid;
  select item_name into v_item from public.found_items where id = v_c.found_item_id;
  update public.claims set status = 'cancelled' where id = p_claim_id;
  insert into public.claim_events(claim_id, action, actor_id, actor_name) values (p_claim_id, 'cancelled', v_uid, v_name);
  if not exists (select 1 from public.claims where found_item_id = v_c.found_item_id and status in ('pending','approved')) then
    update public.found_items set status = 'open' where id = v_c.found_item_id and status = 'in_review';
  end if;
  perform public._log('claim.cancel', 'claims', p_claim_id::text, jsonb_build_object('item', v_item));
  perform public._notify_perm('claims.review', 'status_change', 'ผู้ยื่นยกเลิกคำร้อง', v_name || ' — ' || v_item, 'claim', p_claim_id);
end $$;

-- ---------------------------------------------------------------------
-- I. ส่งมอบสิ่งของ (ต้องมีคำร้องที่อนุมัติแล้วเท่านั้น)
-- ---------------------------------------------------------------------
create or replace function public.record_handover(p_claim_id uuid, p_receiver_name text, p_receiver_ref text,
                                                  p_handover_at timestamptz, p_notes text,
                                                  p_attachments jsonb default '[]'::jsonb)
returns uuid language plpgsql security definer set search_path = public as $$
declare
  v_uid uuid := auth.uid();
  v_c public.claims%rowtype; v_name text; v_item text; v_id uuid;
begin
  if not public.has_perm('handover.manage') then raise exception 'ไม่มีสิทธิ์บันทึกการส่งมอบ'; end if;
  select * into v_c from public.claims where id = p_claim_id for update;
  if not found then raise exception 'ไม่พบคำร้อง'; end if;
  if v_c.status <> 'approved' then raise exception 'ส่งมอบได้เฉพาะคำร้องที่ได้รับอนุมัติแล้วเท่านั้น'; end if;
  if v_c.claimant_id = v_uid then raise exception 'ไม่สามารถส่งมอบสิ่งของให้ตนเองได้'; end if;
  if nullif(btrim(coalesce(p_receiver_name, '')), '') is null then raise exception 'กรุณาระบุชื่อผู้รับ'; end if;
  if p_handover_at is null then raise exception 'กรุณาระบุวันและเวลาส่งมอบ'; end if;
  if p_handover_at > now() + interval '10 minutes' then raise exception 'วันและเวลาส่งมอบต้องไม่เป็นเวลาในอนาคต'; end if;
  select full_name into v_name from public.profiles where id = v_uid;
  select item_name into v_item from public.found_items where id = v_c.found_item_id;

  insert into public.handovers(claim_id, found_item_id, handed_by, handed_by_name, receiver_name, receiver_ref, handover_at, notes)
  values (p_claim_id, v_c.found_item_id, v_uid, v_name, btrim(p_receiver_name),
          nullif(btrim(coalesce(p_receiver_ref, '')), ''), p_handover_at, nullif(btrim(coalesce(p_notes, '')), ''))
  returning id into v_id;

  update public.claims set status = 'completed' where id = p_claim_id;
  update public.found_items set status = 'returned' where id = v_c.found_item_id;
  if v_c.lost_item_id is not null then
    update public.lost_items set status = 'returned' where id = v_c.lost_item_id and status <> 'closed';
  end if;
  insert into public.claim_events(claim_id, action, actor_id, actor_name, note)
  values (p_claim_id, 'handed_over', v_uid, v_name, nullif(btrim(coalesce(p_notes, '')), ''));
  perform public._register_attachments('handover', v_id, 'handover-evidence', coalesce(p_attachments, '[]'::jsonb));
  perform public._log('handover.create', 'handovers', v_id::text, jsonb_build_object('item', v_item));
  perform public._notify(v_c.claimant_id, 'handover', 'ส่งมอบสิ่งของเรียบร้อยแล้ว', v_item, 'claim', p_claim_id);
  perform public._notify((select finder_id from public.found_items where id = v_c.found_item_id),
                         'handover', 'สิ่งของที่ท่านแจ้งว่าพบถูกส่งคืนเจ้าของแล้ว', v_item, 'found', v_c.found_item_id);
  return v_id;
end $$;

-- ---------------------------------------------------------------------
-- J. แดชบอร์ด รายงาน และสถานะระบบ
-- ---------------------------------------------------------------------
create or replace function public.dashboard_summary()
returns jsonb language plpgsql stable security definer set search_path = public as $$
declare v_role text := public.current_app_role(); v_uid uuid := auth.uid(); r jsonb;
begin
  if v_role is null then raise exception 'บัญชีนี้ไม่มีสิทธิ์ใช้งาน'; end if;
  if v_role = 'student' then
    r := jsonb_build_object(
      'scope', 'mine',
      'lost',   (select coalesce(jsonb_object_agg(status, c), '{}'::jsonb) from (select status, count(*) c from public.lost_items  where reporter_id = v_uid group by status) x),
      'found',  (select coalesce(jsonb_object_agg(status, c), '{}'::jsonb) from (select status, count(*) c from public.found_items where finder_id   = v_uid group by status) x),
      'claims', (select coalesce(jsonb_object_agg(status, c), '{}'::jsonb) from (select status, count(*) c from public.claims      where claimant_id = v_uid group by status) x));
  else
    r := jsonb_build_object(
      'scope', 'all',
      'lost',   (select coalesce(jsonb_object_agg(status, c), '{}'::jsonb) from (select status, count(*) c from public.lost_items  group by status) x),
      'found',  (select coalesce(jsonb_object_agg(status, c), '{}'::jsonb) from (select status, count(*) c from public.found_items group by status) x),
      'claims', (select coalesce(jsonb_object_agg(status, c), '{}'::jsonb) from (select status, count(*) c from public.claims      group by status) x),
      'handovers_total', (select count(*) from public.handovers),
      'handovers_30d',   (select count(*) from public.handovers where handover_at > now() - interval '30 days'),
      'users', case when v_role = 'admin'
                 then (select coalesce(jsonb_object_agg(role, c), '{}'::jsonb) from (select role, count(*) c from public.profiles group by role) u)
                 else null end);
  end if;
  return r;
end $$;

create or replace function public.report_summary(p_from date, p_to date, p_bucket text default 'day')
returns jsonb language plpgsql stable security definer set search_path = public as $$
declare v_series jsonb; v_totals jsonb; v_cat jsonb; v_loc jsonb;
begin
  if not (public.has_perm('reports.view') or public.current_app_role() in ('admin','executive')) then
    raise exception 'ไม่มีสิทธิ์ดูรายงาน';
  end if;
  if p_bucket not in ('day','month','year') then raise exception 'รูปแบบรายงานไม่ถูกต้อง'; end if;
  if p_from is null or p_to is null or p_to < p_from then raise exception 'ช่วงวันที่ไม่ถูกต้อง'; end if;
  if p_bucket = 'day' and p_to - p_from > 366 then raise exception 'รายงานรายวันเลือกช่วงได้ไม่เกิน 366 วัน'; end if;
  if p_to - p_from > 18300 then raise exception 'ช่วงวันที่ยาวเกินไป'; end if;

  with b as (
    select d::date as d from generate_series(date_trunc(p_bucket, p_from::timestamp), date_trunc(p_bucket, p_to::timestamp),
                                             ('1 ' || p_bucket)::interval) d
  ), l as (
    select date_trunc(p_bucket, created_at at time zone 'Asia/Bangkok')::date d, count(*) c from public.lost_items
    where (created_at at time zone 'Asia/Bangkok')::date between p_from and p_to group by 1
  ), f as (
    select date_trunc(p_bucket, created_at at time zone 'Asia/Bangkok')::date d, count(*) c from public.found_items
    where (created_at at time zone 'Asia/Bangkok')::date between p_from and p_to group by 1
  ), c as (
    select date_trunc(p_bucket, created_at at time zone 'Asia/Bangkok')::date d, count(*) c from public.claims
    where (created_at at time zone 'Asia/Bangkok')::date between p_from and p_to group by 1
  ), a as (
    select date_trunc(p_bucket, reviewed_at at time zone 'Asia/Bangkok')::date d, count(*) c from public.claims
    where status in ('approved','completed') and (reviewed_at at time zone 'Asia/Bangkok')::date between p_from and p_to group by 1
  ), j as (
    select date_trunc(p_bucket, reviewed_at at time zone 'Asia/Bangkok')::date d, count(*) c from public.claims
    where status = 'rejected' and (reviewed_at at time zone 'Asia/Bangkok')::date between p_from and p_to group by 1
  ), h as (
    select date_trunc(p_bucket, handover_at at time zone 'Asia/Bangkok')::date d, count(*) c from public.handovers
    where (handover_at at time zone 'Asia/Bangkok')::date between p_from and p_to group by 1
  )
  select coalesce(jsonb_agg(jsonb_build_object(
           'bucket', to_char(b.d, 'YYYY-MM-DD'),
           'lost', coalesce(l.c, 0), 'found', coalesce(f.c, 0), 'claims', coalesce(c.c, 0),
           'approved', coalesce(a.c, 0), 'rejected', coalesce(j.c, 0), 'returned', coalesce(h.c, 0)) order by b.d), '[]'::jsonb)
    into v_series
  from b left join l on l.d = b.d left join f on f.d = b.d left join c on c.d = b.d
         left join a on a.d = b.d left join j on j.d = b.d left join h on h.d = b.d;

  select jsonb_build_object(
    'lost',     (select count(*) from public.lost_items  where (created_at at time zone 'Asia/Bangkok')::date between p_from and p_to),
    'found',    (select count(*) from public.found_items where (created_at at time zone 'Asia/Bangkok')::date between p_from and p_to),
    'claims',   (select count(*) from public.claims      where (created_at at time zone 'Asia/Bangkok')::date between p_from and p_to),
    'approved', (select count(*) from public.claims where status in ('approved','completed') and (reviewed_at at time zone 'Asia/Bangkok')::date between p_from and p_to),
    'rejected', (select count(*) from public.claims where status = 'rejected' and (reviewed_at at time zone 'Asia/Bangkok')::date between p_from and p_to),
    'returned', (select count(*) from public.handovers where (handover_at at time zone 'Asia/Bangkok')::date between p_from and p_to),
    'outstanding_lost',  (select count(*) from public.lost_items  where status in ('open','in_review')),
    'outstanding_found', (select count(*) from public.found_items where status in ('open','in_review')),
    'pending_claims',    (select count(*) from public.claims where status = 'pending')
  ) into v_totals;

  select coalesce(jsonb_agg(jsonb_build_object('name', name, 'lost', lc, 'found', fc) order by lc + fc desc, name), '[]'::jsonb) into v_cat
  from (select ic.name,
          (select count(*) from public.lost_items li where li.category_id = ic.id and (li.created_at at time zone 'Asia/Bangkok')::date between p_from and p_to) lc,
          (select count(*) from public.found_items fi where fi.category_id = ic.id and (fi.created_at at time zone 'Asia/Bangkok')::date between p_from and p_to) fc
        from public.item_categories ic) t where lc + fc > 0;

  select coalesce(jsonb_agg(jsonb_build_object('name', loc, 'count', n) order by n desc, loc), '[]'::jsonb) into v_loc
  from (select loc, count(*) n from (
          select lost_location loc from public.lost_items where (created_at at time zone 'Asia/Bangkok')::date between p_from and p_to
          union all
          select found_location from public.found_items where (created_at at time zone 'Asia/Bangkok')::date between p_from and p_to
        ) u group by loc order by n desc, loc limit 10) t;

  return jsonb_build_object('totals', v_totals, 'series', v_series, 'by_category', v_cat, 'by_location', v_loc);
end $$;

create or replace function public.storage_usage()
returns jsonb language plpgsql stable security definer set search_path = public as $$
begin
  if not public.is_admin() then raise exception 'เฉพาะผู้ดูแลระบบ'; end if;
  return (select coalesce(jsonb_agg(jsonb_build_object('bucket', bucket, 'files', n, 'bytes', coalesce(bytes, 0)) order by bucket), '[]'::jsonb)
          from (select bucket, count(*) n, sum(size_bytes) bytes from public.attachments group by bucket) t);
end $$;

create or replace function public.ping()
returns timestamptz language sql stable security definer set search_path = public as $$
  select now() where public.is_active_user()
$$;

-- ---------------------------------------------------------------------
-- K. นำเข้าข้อมูลรายการสิ่งของ (ผู้ดูแลระบบ) — ตรวจข้อมูลทีละแถว ป้องกันซ้ำ และรายงานผล
-- ---------------------------------------------------------------------
create or replace function public.import_items(p_kind text, p_rows jsonb)
returns jsonb language plpgsql security definer set search_path = public as $$
declare
  v_uid uuid := auth.uid();
  v_n integer; i integer; r jsonb;
  v_inserted integer := 0; v_dups integer := 0;
  v_errors jsonb := '[]'::jsonb; v_map jsonb := '[]'::jsonb;
  v_sigs text[] := '{}'; v_sig text;
  v_name text; v_cat_name text; v_cat uuid; v_other uuid; v_cat_other text;
  v_date date; v_time time; v_loc text; v_person text; v_ref text; v_contact text; v_store text;
  v_status text; v_owner uuid; v_new uuid; v_orig uuid;
begin
  if not public.is_admin() then raise exception 'เฉพาะผู้ดูแลระบบ'; end if;
  if p_kind not in ('lost','found') then raise exception 'ชนิดข้อมูลไม่ถูกต้อง'; end if;
  if p_rows is null or jsonb_typeof(p_rows) <> 'array' then raise exception 'รูปแบบข้อมูลไม่ถูกต้อง'; end if;
  v_n := jsonb_array_length(p_rows);
  if v_n = 0 then raise exception 'ไม่มีข้อมูลสำหรับนำเข้า'; end if;
  if v_n > 2000 then raise exception 'นำเข้าได้ไม่เกิน 2,000 แถวต่อครั้ง'; end if;
  select id into v_other from public.item_categories where is_other limit 1;

  for i in 0 .. v_n - 1 loop
    r := p_rows -> i;
    begin
      v_name := nullif(btrim(r ->> 'item_name'), '');
      if v_name is null then raise exception 'ไม่มีชื่อสิ่งของ'; end if;
      v_date := (r ->> 'date')::date;
      if v_date is null then raise exception 'ไม่มีวันที่'; end if;
      v_time := nullif(r ->> 'time', '')::time;
      v_loc := nullif(btrim(r ->> 'location'), '');
      if v_loc is null then raise exception 'ไม่มีสถานที่'; end if;
      v_person := nullif(btrim(r ->> 'person_name'), '');
      if v_person is null then raise exception 'ไม่มีชื่อผู้แจ้ง'; end if;
      v_ref := nullif(btrim(r ->> 'person_ref'), '');
      v_contact := coalesce(nullif(btrim(r ->> 'contact'), ''), '-');
      v_store := nullif(btrim(r ->> 'storage_location'), '');
      if p_kind = 'found' and v_store is null then raise exception 'ไม่มีสถานที่เก็บรักษา'; end if;
      v_orig := nullif(r ->> 'original_id', '')::uuid;
      v_status := coalesce(nullif(r ->> 'status', ''), 'open');
      if v_status not in ('open','in_review','returned','closed') then raise exception 'สถานะไม่ถูกต้อง'; end if;
      if v_status = 'in_review' then v_status := 'open'; end if;

      v_cat_name := nullif(btrim(r ->> 'category'), '');
      v_cat := null; v_cat_other := null;
      if v_cat_name is not null then
        select id into v_cat from public.item_categories where lower(name) = lower(v_cat_name) and not is_other limit 1;
      end if;
      if v_cat is null then
        if v_other is null then raise exception 'ไม่พบประเภทสิ่งของ'; end if;
        v_cat := v_other; v_cat_other := coalesce(v_cat_name, 'ไม่ระบุ');
      end if;

      select user_id into v_owner from public.student_profiles where student_id = v_ref;
      v_owner := coalesce(v_owner, v_uid);

      v_sig := md5(lower(v_name) || '|' || v_date::text || '|' || lower(v_loc) || '|' || lower(v_person));
      if v_sig = any(v_sigs) then v_dups := v_dups + 1; continue; end if;
      if p_kind = 'lost' and exists (select 1 from public.lost_items
          where md5(lower(item_name) || '|' || lost_date::text || '|' || lower(lost_location) || '|' || lower(reporter_name)) = v_sig) then
        v_dups := v_dups + 1; continue;
      end if;
      if p_kind = 'found' and exists (select 1 from public.found_items
          where md5(lower(item_name) || '|' || found_date::text || '|' || lower(found_location) || '|' || lower(finder_name)) = v_sig) then
        v_dups := v_dups + 1; continue;
      end if;

      if p_kind = 'lost' then
        insert into public.lost_items(item_name, category_id, category_other, description, color, distinctive_features,
                                      lost_date, lost_time, lost_location, reporter_id, reporter_name, status)
        values (v_name, v_cat, v_cat_other, nullif(btrim(r ->> 'description'), ''), nullif(btrim(r ->> 'color'), ''),
                nullif(btrim(r ->> 'distinctive_features'), ''), v_date, v_time, v_loc, v_owner, v_person, v_status)
        returning id into v_new;
        insert into public.lost_item_private(item_id, reporter_ref, contact, notes)
        values (v_new, v_ref, v_contact, nullif(btrim(r ->> 'notes'), ''));
      else
        insert into public.found_items(item_name, category_id, category_other, description, color, distinctive_features,
                                       found_date, found_time, found_location, finder_id, finder_name, status)
        values (v_name, v_cat, v_cat_other, nullif(btrim(r ->> 'description'), ''), nullif(btrim(r ->> 'color'), ''),
                nullif(btrim(r ->> 'distinctive_features'), ''), v_date, v_time, v_loc, v_owner, v_person, v_status)
        returning id into v_new;
        insert into public.found_item_private(item_id, finder_ref, contact, storage_location, notes)
        values (v_new, v_ref, v_contact, v_store, nullif(btrim(r ->> 'notes'), ''));
      end if;
      v_sigs := v_sigs || v_sig;
      v_inserted := v_inserted + 1;
      if v_orig is not null then
        v_map := v_map || jsonb_build_array(jsonb_build_object('original_id', v_orig, 'new_id', v_new));
      end if;
    exception when others then
      v_errors := v_errors || jsonb_build_array(jsonb_build_object('row', i + 1, 'message', sqlerrm));
    end;
  end loop;
  return jsonb_build_object('inserted', v_inserted, 'duplicates', v_dups, 'errors', v_errors, 'map', v_map);
end $$;

-- ลงทะเบียนไฟล์แนบของรายการที่นำเข้า (กู้คืนจาก ZIP) — ผู้ดูแลระบบเท่านั้น
create or replace function public.register_attachments_admin(p_owner_type text, p_owner_id uuid, p_attachments jsonb)
returns void language plpgsql security definer set search_path = public as $$
begin
  if not public.is_admin() then raise exception 'เฉพาะผู้ดูแลระบบ'; end if;
  if p_owner_type = 'lost_item' then
    if not exists (select 1 from public.lost_items where id = p_owner_id) then raise exception 'ไม่พบรายการ'; end if;
    perform public._register_attachments('lost_item', p_owner_id, 'lost-item-images', p_attachments);
  elsif p_owner_type = 'found_item' then
    if not exists (select 1 from public.found_items where id = p_owner_id) then raise exception 'ไม่พบรายการ'; end if;
    perform public._register_attachments('found_item', p_owner_id, 'found-item-images', p_attachments);
  else
    raise exception 'ชนิดไฟล์แนบไม่ถูกต้อง';
  end if;
end $$;

-- ---------------------------------------------------------------------
-- L. กำหนดสิทธิ์การเรียกใช้ฟังก์ชัน
-- ---------------------------------------------------------------------
do $$
declare f text;
begin
  -- ฟังก์ชันภายใน: ห้ามเรียกจากผู้ใช้โดยตรง
  foreach f in array array[
    'public._user_has_perm(uuid,text)',
    'public._sanitize(jsonb)',
    'public._log(text,text,text,jsonb)',
    'public._audit()',
    'public._notify_on(text)',
    'public._notify(uuid,text,text,text,text,uuid)',
    'public._notify_perm(text,text,text,text,text,uuid)',
    'public._register_attachments(text,uuid,text,jsonb)'
  ] loop
    execute format('revoke all on function %s from public, anon, authenticated', f);
  end loop;
  -- ฟังก์ชันที่ผู้ใช้ที่เข้าสู่ระบบเรียกได้ (ตรวจสิทธิ์ภายในฟังก์ชันอีกชั้น)
  foreach f in array array[
    'public.current_app_role()',
    'public.is_active_user()',
    'public.is_admin()',
    'public.has_perm(text)',
    'public.is_staff_ops()',
    'public.can_view_all()',
    'public.my_permissions()',
    'public.can_access_attachment(text,uuid,text,uuid)',
    'public.storage_can_read(text,text)',
    'public.log_client_event(text,text,text,jsonb)',
    'public.save_lost_item(uuid,jsonb,jsonb)',
    'public.save_found_item(uuid,jsonb,jsonb)',
    'public.set_item_status(text,uuid,text,text)',
    'public.submit_claim(uuid,uuid,text,text,text,text,jsonb)',
    'public.review_claim(uuid,text,text)',
    'public.cancel_claim(uuid)',
    'public.record_handover(uuid,text,text,timestamptz,text,jsonb)',
    'public.dashboard_summary()',
    'public.report_summary(date,date,text)',
    'public.storage_usage()',
    'public.ping()',
    'public.import_items(text,jsonb)',
    'public.register_attachments_admin(text,uuid,jsonb)'
  ] loop
    execute format('revoke all on function %s from public, anon', f);
    execute format('grant execute on function %s to authenticated', f);
  end loop;
end $$;

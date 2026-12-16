-- =====================================================================
-- KP devFOUND : 01_schema.sql
-- สร้างตาราง ดัชนี ข้อจำกัด และทริกเกอร์พื้นฐาน
-- รันเป็นไฟล์แรกใน Supabase > SQL Editor
-- =====================================================================

-- ---------- ฟังก์ชันอัปเดตเวลาแก้ไข ----------
create or replace function public.set_updated_at()
returns trigger language plpgsql as $$
begin
  new.updated_at = now();
  return new;
end $$;

-- ---------- 1. profiles : ข้อมูลผู้ใช้กลาง (ผูกกับ auth.users) ----------
create table if not exists public.profiles (
  id                 uuid primary key references auth.users(id) on delete cascade,
  role               text not null check (role in ('student','teacher','executive','admin')),
  full_name          text not null check (char_length(btrim(full_name)) between 1 and 120),
  status             text not null default 'active' check (status in ('active','suspended')),
  contact            text check (contact is null or char_length(contact) <= 200),
  must_change_secret boolean not null default false,
  last_login_at      timestamptz,
  created_by         uuid references public.profiles(id) on delete set null,
  created_at         timestamptz not null default now(),
  updated_at         timestamptz not null default now()
);
create index if not exists profiles_role_idx on public.profiles(role, status);
drop trigger if exists trg_profiles_updated on public.profiles;
create trigger trg_profiles_updated before update on public.profiles
  for each row execute function public.set_updated_at();

-- ---------- 2. student_profiles : ข้อมูลนักเรียน (PIN เก็บเป็น hash เท่านั้น) ----------
create table if not exists public.student_profiles (
  user_id        uuid primary key references public.profiles(id) on delete cascade,
  student_id     text not null unique check (student_id ~ '^[0-9]{5}$'),   -- เก็บเป็นข้อความ รักษาเลข 0 นำหน้า
  classroom      text check (classroom is null or char_length(classroom) <= 40),
  pin_hash       text,           -- PBKDF2 (ห้ามอ่านจากฝั่งผู้ใช้)
  pin_salt       text,
  pin_iterations integer,
  pin_set_at     timestamptz,
  created_at     timestamptz not null default now()
);

-- ---------- 3. staff_profiles : ข้อมูลครู/ผู้บริหาร/ผู้ดูแลระบบ ----------
create table if not exists public.staff_profiles (
  user_id        uuid primary key references public.profiles(id) on delete cascade,
  code_lookup    text not null unique,   -- HMAC-SHA256(รหัส 5 ตัว, pepper ฝั่งเซิร์ฟเวอร์) ใช้ค้นหา/ตรวจสอบรหัส
  position       text check (position is null or char_length(position) <= 120),
  department     text check (department is null or char_length(department) <= 120),
  secret_set_at  timestamptz not null default now(),
  created_at     timestamptz not null default now()
);

-- ---------- 13. item_categories : ประเภทสิ่งของ ----------
create table if not exists public.item_categories (
  id          uuid primary key default gen_random_uuid(),
  name        text not null unique check (char_length(btrim(name)) between 1 and 80),
  sort_order  integer not null default 0,
  is_active   boolean not null default true,
  is_other    boolean not null default false,   -- ตัวเลือก "อื่น ๆ" ที่ต้องกรอกข้อความเพิ่ม
  created_at  timestamptz not null default now()
);
create unique index if not exists item_categories_one_other on public.item_categories(is_other) where is_other;

-- ---------- 4. lost_items : รายการแจ้งสิ่งของสูญหาย ----------
create table if not exists public.lost_items (
  id                   uuid primary key default gen_random_uuid(),
  item_name            text not null check (char_length(btrim(item_name)) between 1 and 150),
  category_id          uuid not null references public.item_categories(id) on delete restrict,
  category_other       text check (category_other is null or char_length(category_other) <= 100),
  description          text check (description is null or char_length(description) <= 2000),
  color                text check (color is null or char_length(color) <= 80),
  distinctive_features text check (distinctive_features is null or char_length(distinctive_features) <= 1000),
  lost_date            date not null,
  lost_time            time,
  lost_location        text not null check (char_length(btrim(lost_location)) between 1 and 200),
  reporter_id          uuid not null references public.profiles(id) on delete restrict,
  reporter_name        text not null check (char_length(btrim(reporter_name)) between 1 and 120),
  status               text not null default 'open' check (status in ('open','in_review','returned','closed')),
  closed_reason        text check (closed_reason is null or char_length(closed_reason) <= 500),
  created_at           timestamptz not null default now(),
  updated_at           timestamptz not null default now()
);
create index if not exists lost_items_status_idx   on public.lost_items(status, created_at desc);
create index if not exists lost_items_reporter_idx on public.lost_items(reporter_id);
create index if not exists lost_items_category_idx on public.lost_items(category_id);
create index if not exists lost_items_date_idx     on public.lost_items(lost_date);
drop trigger if exists trg_lost_items_updated on public.lost_items;
create trigger trg_lost_items_updated before update on public.lost_items
  for each row execute function public.set_updated_at();

-- ข้อมูลส่วนตัวของรายการของหาย (เห็นเฉพาะเจ้าของรายการและเจ้าหน้าที่ที่มีสิทธิ์)
create table if not exists public.lost_item_private (
  item_id       uuid primary key references public.lost_items(id) on delete cascade,
  reporter_ref  text check (reporter_ref is null or char_length(reporter_ref) <= 120),  -- เลขประจำตัว/ข้อมูลบัญชีผู้แจ้ง
  contact       text not null check (char_length(btrim(contact)) between 1 and 200),
  notes         text check (notes is null or char_length(notes) <= 1000)
);

-- ---------- 5. found_items : รายการแจ้งสิ่งของที่พบ (แยกจากของหายอย่างชัดเจน) ----------
create table if not exists public.found_items (
  id                   uuid primary key default gen_random_uuid(),
  item_name            text not null check (char_length(btrim(item_name)) between 1 and 150),
  category_id          uuid not null references public.item_categories(id) on delete restrict,
  category_other       text check (category_other is null or char_length(category_other) <= 100),
  description          text check (description is null or char_length(description) <= 2000),
  color                text check (color is null or char_length(color) <= 80),
  distinctive_features text check (distinctive_features is null or char_length(distinctive_features) <= 1000),
  found_date           date not null,
  found_time           time,
  found_location       text not null check (char_length(btrim(found_location)) between 1 and 200),
  finder_id            uuid not null references public.profiles(id) on delete restrict,
  finder_name          text not null check (char_length(btrim(finder_name)) between 1 and 120),
  status               text not null default 'open' check (status in ('open','in_review','returned','closed')),
  closed_reason        text check (closed_reason is null or char_length(closed_reason) <= 500),
  created_at           timestamptz not null default now(),
  updated_at           timestamptz not null default now()
);
create index if not exists found_items_status_idx   on public.found_items(status, created_at desc);
create index if not exists found_items_finder_idx   on public.found_items(finder_id);
create index if not exists found_items_category_idx on public.found_items(category_id);
create index if not exists found_items_date_idx     on public.found_items(found_date);
drop trigger if exists trg_found_items_updated on public.found_items;
create trigger trg_found_items_updated before update on public.found_items
  for each row execute function public.set_updated_at();

create table if not exists public.found_item_private (
  item_id          uuid primary key references public.found_items(id) on delete cascade,
  finder_ref       text check (finder_ref is null or char_length(finder_ref) <= 120),
  contact          text not null check (char_length(btrim(contact)) between 1 and 200),
  storage_location text not null check (char_length(btrim(storage_location)) between 1 and 200),  -- สถานที่เก็บรักษา
  notes            text check (notes is null or char_length(notes) <= 1000)
);

-- ---------- 6. attachments : ไฟล์แนบทั้งหมด (รูป/หลักฐาน/โลโก้) ----------
create table if not exists public.attachments (
  id          uuid primary key default gen_random_uuid(),
  owner_type  text not null check (owner_type in ('lost_item','found_item','claim','handover','school_logo')),
  owner_id    uuid,
  bucket      text not null check (bucket in ('lost-item-images','found-item-images','claim-evidence','handover-evidence','school-logo')),
  path        text not null,
  file_name   text not null check (char_length(file_name) <= 255),
  mime_type   text,
  size_bytes  bigint check (size_bytes is null or size_bytes >= 0),
  uploaded_by uuid references public.profiles(id) on delete set null,
  created_at  timestamptz not null default now(),
  unique (bucket, path)
);
create index if not exists attachments_owner_idx on public.attachments(owner_type, owner_id);

-- ---------- 7. claims : คำร้องขอรับสิ่งของคืน ----------
create table if not exists public.claims (
  id            uuid primary key default gen_random_uuid(),
  claim_no      bigint generated by default as identity unique,
  found_item_id uuid not null references public.found_items(id) on delete restrict,
  lost_item_id  uuid references public.lost_items(id) on delete set null,
  claimant_id   uuid not null references public.profiles(id) on delete restrict,
  claimant_name text not null,
  claimant_ref  text,
  contact       text not null check (char_length(btrim(contact)) between 1 and 200),
  reason        text not null check (char_length(btrim(reason)) between 1 and 1000),
  details       text check (details is null or char_length(details) <= 2000),
  status        text not null default 'pending' check (status in ('pending','approved','rejected','cancelled','completed')),
  reviewed_by   uuid references public.profiles(id) on delete set null,
  reviewed_at   timestamptz,
  review_note   text check (review_note is null or char_length(review_note) <= 1000),
  created_at    timestamptz not null default now(),
  updated_at    timestamptz not null default now()
);
create index if not exists claims_found_idx    on public.claims(found_item_id);
create index if not exists claims_claimant_idx on public.claims(claimant_id);
create index if not exists claims_status_idx   on public.claims(status, created_at desc);
-- ผู้ยื่นหนึ่งคนมีคำร้องที่ยังดำเนินการอยู่ได้เพียง 1 คำร้องต่อสิ่งของ และอนุมัติได้เพียง 1 คำร้องต่อสิ่งของ
create unique index if not exists claims_one_active_per_user_item
  on public.claims(found_item_id, claimant_id) where status in ('pending','approved');
create unique index if not exists claims_one_approved_per_item
  on public.claims(found_item_id) where status = 'approved';
drop trigger if exists trg_claims_updated on public.claims;
create trigger trg_claims_updated before update on public.claims
  for each row execute function public.set_updated_at();

-- ประวัติการดำเนินงานของคำร้อง
create table if not exists public.claim_events (
  id         uuid primary key default gen_random_uuid(),
  claim_id   uuid not null references public.claims(id) on delete cascade,
  action     text not null check (action in ('submitted','approved','rejected','cancelled','handed_over')),
  actor_id   uuid references public.profiles(id) on delete set null,
  actor_name text,
  note       text,
  created_at timestamptz not null default now()
);
create index if not exists claim_events_claim_idx on public.claim_events(claim_id, created_at);

-- ---------- 8. handovers : การส่งมอบสิ่งของ ----------
create table if not exists public.handovers (
  id             uuid primary key default gen_random_uuid(),
  claim_id       uuid not null unique references public.claims(id) on delete restrict,
  found_item_id  uuid not null references public.found_items(id) on delete restrict,
  handed_by      uuid not null references public.profiles(id) on delete restrict,
  handed_by_name text not null,
  receiver_name  text not null check (char_length(btrim(receiver_name)) between 1 and 120),
  receiver_ref   text check (receiver_ref is null or char_length(receiver_ref) <= 120),
  handover_at    timestamptz not null default now(),
  notes          text check (notes is null or char_length(notes) <= 1000),
  created_at     timestamptz not null default now()
);
create index if not exists handovers_at_idx on public.handovers(handover_at desc);

-- ---------- 9. notifications : การแจ้งเตือน ----------
create table if not exists public.notifications (
  id         uuid primary key default gen_random_uuid(),
  user_id    uuid not null references public.profiles(id) on delete cascade,
  type       text not null,
  title      text not null,
  body       text,
  link_kind  text,          -- claim | lost | found | handover
  link_id    uuid,
  is_read    boolean not null default false,
  created_at timestamptz not null default now()
);
create index if not exists notifications_user_idx on public.notifications(user_id, is_read, created_at desc);

-- ---------- 10. activity_logs : ประวัติการใช้งาน (ห้ามบันทึกรหัสผ่าน/PIN) ----------
create table if not exists public.activity_logs (
  id          bigint generated always as identity primary key,
  actor_id    uuid references public.profiles(id) on delete set null,
  actor_name  text,
  actor_role  text,
  action      text not null,
  entity_type text,
  entity_id   text,
  details     jsonb not null default '{}'::jsonb,
  created_at  timestamptz not null default now()
);
create index if not exists activity_logs_time_idx  on public.activity_logs(created_at desc);
create index if not exists activity_logs_actor_idx on public.activity_logs(actor_id, created_at desc);
create index if not exists activity_logs_action_idx on public.activity_logs(action);

-- ---------- 11. import_export_logs : ประวัตินำเข้า/ส่งออก ----------
create table if not exists public.import_export_logs (
  id            uuid primary key default gen_random_uuid(),
  actor_id      uuid not null references public.profiles(id) on delete cascade,
  direction     text not null check (direction in ('import','export')),
  format        text not null check (format in ('csv','json','zip')),
  target        text not null,
  file_name     text,
  row_count     integer not null default 0,
  success_count integer not null default 0,
  fail_count    integer not null default 0,
  checksum      text,
  status        text not null check (status in ('success','partial','failed')),
  details       jsonb not null default '{}'::jsonb,
  created_at    timestamptz not null default now()
);
create index if not exists import_export_logs_time_idx on public.import_export_logs(created_at desc);

-- ---------- 12. system_settings : การตั้งค่าระบบ ----------
create table if not exists public.system_settings (
  key         text primary key,
  value       jsonb not null,
  is_public   boolean not null default false,   -- true = ผู้ที่ยังไม่เข้าสู่ระบบอ่านได้ (เช่น ชื่อโรงเรียน, โลโก้)
  description text,
  updated_by  uuid references public.profiles(id) on delete set null,
  updated_at  timestamptz not null default now()
);

-- ---------- 14. user_permissions : สิทธิ์เพิ่มเติมของครู ----------
create table if not exists public.user_permissions (
  id          uuid primary key default gen_random_uuid(),
  user_id     uuid not null references public.profiles(id) on delete cascade,
  permission  text not null check (permission in ('items.manage','claims.review','handover.manage','reports.view')),
  granted_by  uuid references public.profiles(id) on delete set null,
  created_at  timestamptz not null default now(),
  unique (user_id, permission)
);

-- ---------- ตารางภายใน: จำกัดการลองผิด (ใช้โดย Edge Function เท่านั้น) ----------
create table if not exists public.auth_attempts (
  key          text primary key,
  fail_count   integer not null default 0,
  first_fail_at timestamptz not null default now(),
  locked_until timestamptz
);

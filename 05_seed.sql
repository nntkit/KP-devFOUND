-- =====================================================================
-- KP devFOUND : 05_seed.sql
-- ค่าเริ่มต้นของระบบ (ประเภทสิ่งของ + การตั้งค่า) — แก้ไขได้ภายหลังที่เมนู "ตั้งค่าระบบ"
-- ไม่ใช่ข้อมูลจำลอง: ไม่มีผู้ใช้ รายการสิ่งของ หรือคำร้องปลอมอยู่ในไฟล์นี้
-- รันหลัง 04_storage_policies.sql
-- =====================================================================

insert into public.item_categories (name, sort_order, is_other) values
  ('บัตรและเอกสาร',                     10, false),
  ('อุปกรณ์อิเล็กทรอนิกส์',              20, false),
  ('เครื่องเขียนและหนังสือเรียน',         30, false),
  ('กระเป๋าและถุง',                      40, false),
  ('เครื่องแต่งกายและชุดนักเรียน',        50, false),
  ('ของใช้ส่วนตัว (แว่นตา กระติกน้ำ ร่ม)', 60, false),
  ('อุปกรณ์กีฬา',                        70, false),
  ('เครื่องประดับและนาฬิกา',             80, false),
  ('กุญแจ',                              90, false),
  ('อื่น ๆ',                            999, true)
on conflict (name) do nothing;

insert into public.system_settings (key, value, is_public, description) values
  ('school',   '{"name":"โรงเรียนโกรกพระ สพม.นครสวรรค์","short_name":"โรงเรียนโกรกพระ","address":"","phone":""}'::jsonb, true,  'ข้อมูลโรงเรียน'),
  ('app',      '{"system_name":"KP devFOUND","system_full_name":"ระบบบริหารจัดการสิ่งของสูญหายและสิ่งของที่พบภายในโรงเรียน"}'::jsonb, true, 'ชื่อระบบ'),
  ('logo',     '{"bucket":"school-logo","path":null}'::jsonb, true, 'โลโก้โรงเรียน (ตั้งค่าจากเมนูตั้งค่าระบบ)'),
  ('form_colors',    '["ขาว","ดำ","เทา","แดง","ชมพู","ส้ม","เหลือง","เขียว","ฟ้า","น้ำเงิน","ม่วง","น้ำตาล","ครีม","หลายสี","อื่น ๆ"]'::jsonb, false, 'ตัวเลือกสี'),
  ('form_locations', '["ห้องเรียน","โรงอาหาร","สนามกีฬา","ห้องสมุด","ห้องน้ำ","ลานกิจกรรม","ที่จอดรถ","ห้องปฏิบัติการ","อื่น ๆ"]'::jsonb, false, 'ตัวเลือกสถานที่'),
  ('teacher_default_permissions', '["items.manage","claims.review","handover.manage","reports.view"]'::jsonb, false, 'สิทธิ์เริ่มต้นของครูทุกคน'),
  ('notifications', '{"claim_new":true,"claim_approved":true,"claim_rejected":true,"status_change":true,"handover":true,"item_status":true}'::jsonb, false, 'เปิด/ปิดการแจ้งเตือนแต่ละชนิด'),
  ('storage',  '{"max_upload_mb":5,"max_files_per_item":8}'::jsonb, false, 'การจัดเก็บไฟล์'),
  ('general',  '{"page_size":20,"require_claim_evidence":false,"max_active_claims_per_user":3}'::jsonb, false, 'การทำงานทั่วไป')
on conflict (key) do nothing;

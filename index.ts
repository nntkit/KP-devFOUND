// =====================================================================
// KP devFOUND : Edge Function "bootstrap"  (ปิด verify_jwt — ใช้ครั้งเดียวตอนติดตั้ง)
//
// สร้างบัญชี Admin คนแรก เมื่อ "ยังไม่มี Admin ในระบบ" เท่านั้น และต้องส่ง header
//   x-bootstrap-secret: <ค่า BOOTSTRAP_SECRET ที่ตั้งใน Edge Function Secrets>
// รหัสเริ่มต้น = KP999 (ตามข้อกำหนด) และตั้งธง must_change_secret = true
// เว็บจะบังคับให้เปลี่ยนรหัสทันทีหลังเข้าสู่ระบบครั้งแรก
// แนะนำ: หลังสร้างเสร็จให้ลบ BOOTSTRAP_SECRET และปิด/ลบฟังก์ชันนี้
// =====================================================================
import {
  createAuthUser, HttpError, json, logActivity, readBody, serve, staffLookup, str, timingSafeEqual,
} from "../_shared/mod.ts";

const DEFAULT_ADMIN_CODE = "KP999";

serve(async (req, db) => {
  const secret = Deno.env.get("BOOTSTRAP_SECRET") ?? "";
  if (secret.length < 16) throw new HttpError(503, "ยังไม่ได้ตั้งค่า BOOTSTRAP_SECRET (อย่างน้อย 16 ตัวอักษร) ใน Edge Function Secrets");
  const given = req.headers.get("x-bootstrap-secret") ?? "";
  if (!timingSafeEqual(given, secret)) throw new HttpError(403, "รหัสสำหรับติดตั้งไม่ถูกต้อง");

  const { count } = await db.from("profiles").select("id", { count: "exact", head: true }).eq("role", "admin");
  if (count && count > 0) throw new HttpError(409, "มีผู้ดูแลระบบในระบบแล้ว ไม่สามารถสร้างซ้ำได้");

  const body = await readBody(req);
  const full_name = str(body.full_name, 120) || "ผู้ดูแลระบบ";

  const id = await createAuthUser(db);
  const p = await db.from("profiles").insert({ id, role: "admin", full_name, must_change_secret: true });
  const s = p.error ? p : await db.from("staff_profiles").insert({ user_id: id, code_lookup: await staffLookup(DEFAULT_ADMIN_CODE), position: "ผู้ดูแลระบบ" });
  if (s.error) {
    await db.from("profiles").delete().eq("id", id);
    await db.auth.admin.deleteUser(id);
    throw new HttpError(500, "สร้างบัญชีผู้ดูแลระบบไม่สำเร็จ");
  }
  await logActivity(db, { actor_id: id, action: "system.bootstrap", entity_type: "profiles", entity_id: id });
  return json(req, { ok: true, message: "สร้างผู้ดูแลระบบแล้ว: เข้าสู่ระบบด้วยรหัสเริ่มต้นและเปลี่ยนรหัสทันที" });
});

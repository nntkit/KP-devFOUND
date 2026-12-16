// =====================================================================
// KP devFOUND : Edge Function "auth"  (ปิด verify_jwt — ใช้ก่อนเข้าสู่ระบบ)
//
// action: "login"    { code, pin? }  — ช่องเดียว: เลข 5 หลัก = นักเรียน / รหัส 5 ตัวมีตัวอักษร = ครู ผู้บริหาร Admin
//         "set_pin"  { code, pin, pin_confirm }  — นักเรียนที่ยังไม่เคยตั้ง PIN
//
// คืนค่า: { next: "set_pin" | "enter_pin" | "done", token_hash? }
// เมื่อ next = "done" เบราว์เซอร์เรียก supabase.auth.verifyOtp({ token_hash, type: "magiclink" })
// =====================================================================
import {
  attemptKeyStudent, clearFails, clientIp, hashPin, HttpError, isPin, isStaffCode, isStudentId, issueSession, json,
  lockedSeconds, lockMessage, logActivity, MAX_FAILS_GLOBAL_STAFF, MAX_FAILS_PER_IP, MAX_FAILS_PER_TARGET, readBody,
  registerFail, serve, staffLookup, str, timingSafeEqual, weakPin, type Db,
} from "../_shared/mod.ts";

async function ipGuard(db: Db, ip: string) {
  const left = await lockedSeconds(db, "ip:" + ip);
  if (left > 0) throw new HttpError(429, lockMessage(left), { locked: true });
}

async function failIp(db: Db, ip: string) {
  await registerFail(db, "ip:" + ip, MAX_FAILS_PER_IP);
}

async function finishLogin(db: Db, userId: string, role: string, via: string) {
  await db.from("profiles").update({ last_login_at: new Date().toISOString() }).eq("id", userId);
  await logActivity(db, { actor_id: userId, action: "auth.login", entity_type: "profiles", entity_id: userId, details: { role, via } });
  const s = await issueSession(db, userId);
  return { next: "done", role, token_hash: s.token_hash };
}

serve(async (req, db) => {
  const body = await readBody(req);
  const action = str(body.action, 20);
  const code = str(body.code, 20);
  const ip = clientIp(req);
  await ipGuard(db, ip);

  // ================= นักเรียน =================
  if (isStudentId(code)) {
    const { data: sp } = await db.from("student_profiles").select("user_id, pin_hash, pin_salt, pin_iterations").eq("student_id", code).maybeSingle();
    if (!sp) {
      await failIp(db, ip);
      await logActivity(db, { action: "auth.login_failed", details: { reason: "student_not_found" } });
      throw new HttpError(404, "ไม่พบบัญชีนักเรียนเลขประจำตัวนี้ กรุณาตรวจสอบเลข หรือติดต่อผู้ดูแลระบบ");
    }
    const { data: prof } = await db.from("profiles").select("id, status, role").eq("id", sp.user_id).maybeSingle();
    if (!prof || prof.status !== "active") throw new HttpError(403, "บัญชีนี้ถูกระงับการใช้งาน กรุณาติดต่อผู้ดูแลระบบ");

    const key = await attemptKeyStudent(code);
    const left = await lockedSeconds(db, key);
    if (left > 0) throw new HttpError(429, lockMessage(left), { locked: true });

    if (action === "set_pin") {
      if (sp.pin_hash) throw new HttpError(409, "บัญชีนี้ตั้ง PIN แล้ว กรุณาเข้าสู่ระบบด้วย PIN เดิม");
      const pin = str(body.pin, 10), confirm = str(body.pin_confirm, 10);
      if (!isPin(pin)) throw new HttpError(400, "PIN ต้องเป็นตัวเลข 6 หลักเท่านั้น");
      if (weakPin(pin)) throw new HttpError(400, "PIN เดาง่ายเกินไป (เช่น 111111 หรือ 123456) กรุณาเลือก PIN อื่น");
      if (pin !== confirm) throw new HttpError(400, "PIN และการยืนยัน PIN ไม่ตรงกัน");
      const h = await hashPin(pin);
      // เงื่อนไข pin_hash is null ป้องกันการตั้งซ้อนกันพร้อมกัน
      const { data: upd, error } = await db.from("student_profiles")
        .update({ pin_hash: h.hash, pin_salt: h.salt, pin_iterations: h.iterations, pin_set_at: new Date().toISOString() })
        .eq("user_id", sp.user_id).is("pin_hash", null).select("user_id");
      if (error) throw new HttpError(500, "บันทึก PIN ไม่สำเร็จ กรุณาลองใหม่");
      if (!upd?.length) throw new HttpError(409, "บัญชีนี้ตั้ง PIN แล้ว กรุณาเข้าสู่ระบบด้วย PIN เดิม");
      await logActivity(db, { actor_id: sp.user_id, action: "auth.pin_set", entity_type: "profiles", entity_id: sp.user_id });
      return json(req, await finishLogin(db, sp.user_id, "student", "set_pin"));
    }

    if (action !== "login") throw new HttpError(400, "คำสั่งไม่ถูกต้อง");
    if (!sp.pin_hash) return json(req, { next: "set_pin" });
    const pin = str(body.pin, 10);
    if (!pin) return json(req, { next: "enter_pin" });
    if (!isPin(pin)) throw new HttpError(400, "PIN ต้องเป็นตัวเลข 6 หลัก");

    const h = await hashPin(pin, sp.pin_salt, sp.pin_iterations ?? undefined);
    if (!timingSafeEqual(h.hash, sp.pin_hash)) {
      const r = await registerFail(db, key, MAX_FAILS_PER_TARGET);
      await failIp(db, ip);
      await logActivity(db, { actor_id: sp.user_id, action: "auth.login_failed", entity_type: "profiles", entity_id: sp.user_id, details: { reason: "wrong_pin", locked: r.locked } });
      if (r.locked) throw new HttpError(429, "ใส่ PIN ผิดครบ 5 ครั้ง บัญชีถูกล็อกชั่วคราว 15 นาที (หรือให้ผู้ดูแลระบบรีเซ็ต PIN)", { locked: true });
      throw new HttpError(401, `PIN ไม่ถูกต้อง (เหลืออีก ${r.remaining} ครั้งก่อนถูกล็อกชั่วคราว)`, { remaining: r.remaining });
    }
    await clearFails(db, key);
    return json(req, await finishLogin(db, sp.user_id, "student", "pin"));
  }

  // ================= ครู / ผู้บริหาร / Admin =================
  if (isStaffCode(code)) {
    if (action !== "login") throw new HttpError(400, "คำสั่งไม่ถูกต้อง");
    const globalLeft = await lockedSeconds(db, "global:staff");
    if (globalLeft > 0) throw new HttpError(429, lockMessage(globalLeft), { locked: true });

    const lookup = await staffLookup(code);
    const { data: st } = await db.from("staff_profiles").select("user_id").eq("code_lookup", lookup).maybeSingle();
    if (!st) {
      await failIp(db, ip);
      await registerFail(db, "global:staff", MAX_FAILS_GLOBAL_STAFF);
      await logActivity(db, { action: "auth.login_failed", details: { reason: "staff_code_invalid" } });
      throw new HttpError(401, "รหัสไม่ถูกต้อง กรุณาตรวจสอบรหัสที่ได้รับจากผู้ดูแลระบบ");
    }
    const { data: prof } = await db.from("profiles").select("id, role, status").eq("id", st.user_id).maybeSingle();
    if (!prof || prof.status !== "active") throw new HttpError(403, "บัญชีนี้ถูกระงับการใช้งาน กรุณาติดต่อผู้ดูแลระบบ");
    return json(req, await finishLogin(db, prof.id, prof.role, "code"));
  }

  throw new HttpError(400, "รูปแบบรหัสไม่ถูกต้อง: นักเรียนใช้เลขประจำตัว 5 หลัก / บุคลากรใช้รหัส 5 ตัวอักษร (ตัวอักษรอังกฤษหรือตัวเลข)");
});

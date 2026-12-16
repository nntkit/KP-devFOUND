// =====================================================================
// KP devFOUND : Edge Function "account"  (เปิด verify_jwt — ต้องเข้าสู่ระบบก่อน)
//
// งานที่ต้องใช้สิทธิ์พิเศษ (service role) อยู่ที่นี่ ไม่อยู่ในเบราว์เซอร์:
//   Admin เท่านั้น: create_user, update_user, set_status, set_role, reset_staff_code, reset_pin, import_students
//   ผู้ใช้ทุกคน   : change_own_code (บุคลากร), change_own_pin (นักเรียน)
// รหัสบุคลากรที่ระบบสร้างให้จะส่งกลับ "ครั้งเดียว" ในผลลัพธ์ ไม่เก็บเป็นข้อความธรรมดา
// =====================================================================
import {
  attemptKeyStudent, clearFails, clientIp, createAuthUser, generateStaffCode, getCaller, hashPin, HttpError, isPin,
  isStaffCode, isStudentId, json, lockedSeconds, lockMessage, logActivity, MAX_FAILS_PER_TARGET, readBody, registerFail,
  serve, staffLookup, str, timingSafeEqual, weakPin, type Caller, type Db,
} from "../_shared/mod.ts";

type Role = "student" | "teacher" | "executive" | "admin";
const ROLES: Role[] = ["student", "teacher", "executive", "admin"];
const STAFF_ROLES: Role[] = ["teacher", "executive", "admin"];

function requireAdmin(c: Caller) {
  if (c.role !== "admin") throw new HttpError(403, "เฉพาะผู้ดูแลระบบเท่านั้นที่ดำเนินการนี้ได้");
}

async function codeTaken(db: Db, code: string, exceptUser?: string): Promise<boolean> {
  const lookup = await staffLookup(code);
  const { data } = await db.from("staff_profiles").select("user_id").eq("code_lookup", lookup).maybeSingle();
  return !!data && data.user_id !== exceptUser;
}

async function pickStaffCode(db: Db, wanted: string, exceptUser?: string): Promise<string> {
  if (wanted) {
    if (!isStaffCode(wanted)) throw new HttpError(400, "รหัสต้องยาว 5 ตัวอักษร เป็นตัวอักษรอังกฤษหรือตัวเลข และมีตัวอักษรอังกฤษอย่างน้อย 1 ตัว");
    if (await codeTaken(db, wanted, exceptUser)) throw new HttpError(409, "รหัสนี้ถูกใช้แล้ว กรุณาใช้รหัสอื่น");
    return wanted.toUpperCase();
  }
  for (let i = 0; i < 20; i++) {
    const c = generateStaffCode();
    if (!(await codeTaken(db, c))) return c;
  }
  throw new HttpError(500, "สร้างรหัสไม่สำเร็จ กรุณาลองใหม่");
}

async function rollbackUser(db: Db, id: string) {
  await db.from("profiles").delete().eq("id", id);
  await db.auth.admin.deleteUser(id);
}

async function createStudent(db: Db, actor: Caller, f: { student_id: string; full_name: string; classroom: string; contact: string }) {
  if (!isStudentId(f.student_id)) throw new HttpError(400, "เลขประจำตัวนักเรียนต้องเป็นตัวเลข 5 หลัก");
  if (!f.full_name) throw new HttpError(400, "กรุณากรอกชื่อ-นามสกุล");
  const { data: dup } = await db.from("student_profiles").select("user_id").eq("student_id", f.student_id).maybeSingle();
  if (dup) throw new HttpError(409, `เลขประจำตัว ${f.student_id} มีในระบบแล้ว`);
  const id = await createAuthUser(db);
  const p = await db.from("profiles").insert({ id, role: "student", full_name: f.full_name, contact: f.contact || null, created_by: actor.id });
  const s = p.error ? p : await db.from("student_profiles").insert({ user_id: id, student_id: f.student_id, classroom: f.classroom || null });
  if (s.error) { await rollbackUser(db, id); throw new HttpError(500, "บันทึกบัญชีนักเรียนไม่สำเร็จ"); }
  return id;
}

serve(async (req, db) => {
  const caller = await getCaller(req, db);
  const body = await readBody(req);
  const action = str(body.action, 40);
  const ip = clientIp(req);

  // ---------------------------------------------------------------- สร้างบัญชี
  if (action === "create_user") {
    requireAdmin(caller);
    const role = str(body.role, 20) as Role;
    if (!ROLES.includes(role)) throw new HttpError(400, "บทบาทไม่ถูกต้อง");
    const full_name = str(body.full_name, 120);
    if (!full_name) throw new HttpError(400, "กรุณากรอกชื่อ-นามสกุล");
    const contact = str(body.contact, 200);

    if (role === "student") {
      const id = await createStudent(db, caller, { student_id: str(body.student_id, 10), full_name, classroom: str(body.classroom, 40), contact });
      await logActivity(db, { actor_id: caller.id, action: "user.create", entity_type: "profiles", entity_id: id, details: { role, label: full_name } });
      return json(req, { ok: true, user_id: id });
    }

    const code = await pickStaffCode(db, str(body.code, 10));
    const id = await createAuthUser(db);
    const p = await db.from("profiles").insert({ id, role, full_name, contact: contact || null, created_by: caller.id });
    const s = p.error ? p : await db.from("staff_profiles").insert({
      user_id: id, code_lookup: await staffLookup(code), position: str(body.position, 120) || null, department: str(body.department, 120) || null,
    });
    if (s.error) { await rollbackUser(db, id); throw new HttpError(500, "บันทึกบัญชีไม่สำเร็จ"); }
    await logActivity(db, { actor_id: caller.id, action: "user.create", entity_type: "profiles", entity_id: id, details: { role, label: full_name } });
    return json(req, { ok: true, user_id: id, code });   // แสดงรหัสครั้งเดียว
  }

  // ---------------------------------------------------------------- แก้ไขข้อมูลบัญชี
  if (action === "update_user") {
    requireAdmin(caller);
    const uid = str(body.user_id, 50);
    const { data: p } = await db.from("profiles").select("id, role").eq("id", uid).maybeSingle();
    if (!p) throw new HttpError(404, "ไม่พบบัญชีผู้ใช้");
    const full_name = str(body.full_name, 120);
    if (!full_name) throw new HttpError(400, "กรุณากรอกชื่อ-นามสกุล");
    const { error } = await db.from("profiles").update({ full_name, contact: str(body.contact, 200) || null }).eq("id", uid);
    if (error) throw new HttpError(500, "บันทึกไม่สำเร็จ");
    if (p.role === "student") {
      const patch: Record<string, unknown> = { classroom: str(body.classroom, 40) || null };
      const sid = str(body.student_id, 10);
      if (sid) {
        if (!isStudentId(sid)) throw new HttpError(400, "เลขประจำตัวนักเรียนต้องเป็นตัวเลข 5 หลัก");
        const { data: dup } = await db.from("student_profiles").select("user_id").eq("student_id", sid).neq("user_id", uid).maybeSingle();
        if (dup) throw new HttpError(409, "เลขประจำตัวนี้มีในระบบแล้ว");
        patch.student_id = sid;
      }
      const r = await db.from("student_profiles").update(patch).eq("user_id", uid);
      if (r.error) throw new HttpError(500, "บันทึกไม่สำเร็จ");
    } else {
      const r = await db.from("staff_profiles").update({ position: str(body.position, 120) || null, department: str(body.department, 120) || null }).eq("user_id", uid);
      if (r.error) throw new HttpError(500, "บันทึกไม่สำเร็จ");
    }
    await logActivity(db, { actor_id: caller.id, action: "user.update", entity_type: "profiles", entity_id: uid, details: { label: full_name } });
    return json(req, { ok: true });
  }

  // ---------------------------------------------------------------- ระงับ / เปิดใช้งาน
  if (action === "set_status") {
    requireAdmin(caller);
    const uid = str(body.user_id, 50), status = str(body.status, 20);
    if (!["active", "suspended"].includes(status)) throw new HttpError(400, "สถานะไม่ถูกต้อง");
    if (uid === caller.id) throw new HttpError(400, "ไม่สามารถระงับบัญชีของตนเองได้");
    const { data: p } = await db.from("profiles").select("id, role, status, full_name").eq("id", uid).maybeSingle();
    if (!p) throw new HttpError(404, "ไม่พบบัญชีผู้ใช้");
    if (status === "suspended" && p.role === "admin") {
      const { count } = await db.from("profiles").select("id", { count: "exact", head: true }).eq("role", "admin").eq("status", "active").neq("id", uid);
      if (!count) throw new HttpError(400, "ต้องมีผู้ดูแลระบบที่ใช้งานได้อย่างน้อย 1 บัญชี");
    }
    await db.from("profiles").update({ status }).eq("id", uid);
    // ระงับ = RLS และ getCaller ปฏิเสธบัญชีที่ไม่ active ทันที (ไม่ต้องรอเซสชันหมดอายุ)
    if (status === "suspended") { try { await db.auth.admin.signOut(uid, "global" as never); } catch { /* ไม่เป็นไร: RLS ปฏิเสธบัญชีที่ถูกระงับอยู่แล้ว */ } }
    await logActivity(db, { actor_id: caller.id, action: status === "suspended" ? "user.suspend" : "user.activate", entity_type: "profiles", entity_id: uid, details: { label: p.full_name } });
    return json(req, { ok: true });
  }

  // ---------------------------------------------------------------- เปลี่ยนบทบาทของบุคลากร
  if (action === "set_role") {
    requireAdmin(caller);
    const uid = str(body.user_id, 50), role = str(body.role, 20) as Role;
    if (!STAFF_ROLES.includes(role)) throw new HttpError(400, "เปลี่ยนบทบาทได้เฉพาะ ครู / ผู้บริหาร / ผู้ดูแลระบบ");
    if (uid === caller.id) throw new HttpError(400, "ไม่สามารถเปลี่ยนบทบาทของตนเองได้");
    const { data: p } = await db.from("profiles").select("id, role, full_name").eq("id", uid).maybeSingle();
    if (!p) throw new HttpError(404, "ไม่พบบัญชีผู้ใช้");
    if (p.role === "student") throw new HttpError(400, "ไม่สามารถเปลี่ยนบทบาทของนักเรียนได้");
    if (p.role === "admin" && role !== "admin") {
      const { count } = await db.from("profiles").select("id", { count: "exact", head: true }).eq("role", "admin").eq("status", "active").neq("id", uid);
      if (!count) throw new HttpError(400, "ต้องมีผู้ดูแลระบบที่ใช้งานได้อย่างน้อย 1 บัญชี");
    }
    await db.from("profiles").update({ role }).eq("id", uid);
    if (role !== "teacher") await db.from("user_permissions").delete().eq("user_id", uid);
    await logActivity(db, { actor_id: caller.id, action: "user.set_role", entity_type: "profiles", entity_id: uid, details: { label: p.full_name, from: p.role, to: role } });
    return json(req, { ok: true });
  }

  // ---------------------------------------------------------------- รีเซ็ตรหัสบุคลากร (Admin)
  if (action === "reset_staff_code") {
    requireAdmin(caller);
    const uid = str(body.user_id, 50);
    const { data: p } = await db.from("profiles").select("id, role, full_name").eq("id", uid).maybeSingle();
    if (!p || p.role === "student") throw new HttpError(404, "ไม่พบบัญชีบุคลากร");
    const code = await pickStaffCode(db, str(body.code, 10), uid);
    const { error } = await db.from("staff_profiles").update({ code_lookup: await staffLookup(code), secret_set_at: new Date().toISOString() }).eq("user_id", uid);
    if (error) throw new HttpError(500, "บันทึกไม่สำเร็จ");
    if (uid !== caller.id) await db.from("profiles").update({ must_change_secret: false }).eq("id", uid);
    await logActivity(db, { actor_id: caller.id, action: "user.reset_code", entity_type: "profiles", entity_id: uid, details: { label: p.full_name } });
    return json(req, { ok: true, code });
  }

  // ---------------------------------------------------------------- รีเซ็ต PIN นักเรียน (Admin)
  if (action === "reset_pin") {
    requireAdmin(caller);
    const uid = str(body.user_id, 50);
    const { data: sp } = await db.from("student_profiles").select("user_id, student_id").eq("user_id", uid).maybeSingle();
    if (!sp) throw new HttpError(404, "ไม่พบบัญชีนักเรียน");
    await db.from("student_profiles").update({ pin_hash: null, pin_salt: null, pin_iterations: null, pin_set_at: null }).eq("user_id", uid);
    await clearFails(db, await attemptKeyStudent(sp.student_id));
    await logActivity(db, { actor_id: caller.id, action: "user.reset_pin", entity_type: "profiles", entity_id: uid });
    return json(req, { ok: true });
  }

  // ---------------------------------------------------------------- นำเข้านักเรียนจำนวนมาก (Admin)
  if (action === "import_students") {
    requireAdmin(caller);
    const rows = Array.isArray(body.rows) ? body.rows as Record<string, unknown>[] : [];
    if (!rows.length) throw new HttpError(400, "ไม่มีข้อมูลสำหรับนำเข้า");
    if (rows.length > 500) throw new HttpError(400, "นำเข้าได้ไม่เกิน 500 รายการต่อครั้ง");
    let inserted = 0, duplicates = 0;
    const errors: { row: number; message: string }[] = [];
    const seen = new Set<string>();
    for (let i = 0; i < rows.length; i++) {
      const r = rows[i] ?? {};
      const sid = str(r.student_id, 10).padStart(str(r.student_id, 10).length && /^\d+$/.test(str(r.student_id, 10)) ? 5 : 0, "0");
      try {
        if (seen.has(sid)) { duplicates++; continue; }
        seen.add(sid);
        await createStudent(db, caller, { student_id: sid, full_name: str(r.full_name, 120), classroom: str(r.classroom, 40), contact: str(r.contact, 200) });
        inserted++;
      } catch (e) {
        if (e instanceof HttpError && e.status === 409) duplicates++;
        else errors.push({ row: i + 1, message: e instanceof HttpError ? e.message : "ผิดพลาด" });
      }
    }
    await logActivity(db, { actor_id: caller.id, action: "user.import_students", entity_type: "profiles", details: { inserted, duplicates, errors: errors.length } });
    return json(req, { ok: true, inserted, duplicates, errors });
  }

  // ---------------------------------------------------------------- เปลี่ยนรหัสของตนเอง (บุคลากร)
  if (action === "change_own_code") {
    if (caller.role === "student") throw new HttpError(403, "นักเรียนใช้ PIN ไม่ใช่รหัสบุคลากร");
    const current = str(body.current_code, 10), next = str(body.new_code, 10);
    const key = "chg:" + caller.id;
    const left = await lockedSeconds(db, key);
    if (left > 0) throw new HttpError(429, lockMessage(left), { locked: true });
    const { data: st } = await db.from("staff_profiles").select("code_lookup").eq("user_id", caller.id).maybeSingle();
    if (!st || !isStaffCode(current) || !timingSafeEqual(await staffLookup(current), st.code_lookup)) {
      const r = await registerFail(db, key, MAX_FAILS_PER_TARGET);
      throw new HttpError(401, r.locked ? "ใส่รหัสเดิมผิดหลายครั้ง ถูกล็อกชั่วคราว 15 นาที" : "รหัสเดิมไม่ถูกต้อง");
    }
    await clearFails(db, key);
    if (next.toUpperCase() === current.toUpperCase()) throw new HttpError(400, "รหัสใหม่ต้องไม่ซ้ำรหัสเดิม");
    if (/^(KP999|ABCDE|12345|AAAAA|00000)$/i.test(next)) throw new HttpError(400, "รหัสนี้เดาง่ายเกินไป กรุณาเลือกรหัสอื่น");
    const code = await pickStaffCode(db, next, caller.id);
    const { error } = await db.from("staff_profiles").update({ code_lookup: await staffLookup(code), secret_set_at: new Date().toISOString() }).eq("user_id", caller.id);
    if (error) throw new HttpError(500, "บันทึกไม่สำเร็จ");
    await db.from("profiles").update({ must_change_secret: false }).eq("id", caller.id);
    await logActivity(db, { actor_id: caller.id, action: "auth.code_changed", entity_type: "profiles", entity_id: caller.id });
    return json(req, { ok: true });
  }

  // ---------------------------------------------------------------- เปลี่ยน PIN ของตนเอง (นักเรียน)
  if (action === "change_own_pin") {
    if (caller.role !== "student") throw new HttpError(403, "เฉพาะนักเรียน");
    const cur = str(body.current_pin, 10), next = str(body.new_pin, 10), conf = str(body.confirm_pin, 10);
    if (!isPin(next)) throw new HttpError(400, "PIN ใหม่ต้องเป็นตัวเลข 6 หลัก");
    if (weakPin(next)) throw new HttpError(400, "PIN เดาง่ายเกินไป กรุณาเลือก PIN อื่น");
    if (next !== conf) throw new HttpError(400, "PIN ใหม่และการยืนยันไม่ตรงกัน");
    const key = "chg:" + caller.id;
    const left = await lockedSeconds(db, key);
    if (left > 0) throw new HttpError(429, lockMessage(left), { locked: true });
    const { data: sp } = await db.from("student_profiles").select("pin_hash, pin_salt, pin_iterations").eq("user_id", caller.id).maybeSingle();
    if (!sp?.pin_hash || !isPin(cur)) throw new HttpError(401, "PIN เดิมไม่ถูกต้อง");
    const h0 = await hashPin(cur, sp.pin_salt, sp.pin_iterations ?? undefined);
    if (!timingSafeEqual(h0.hash, sp.pin_hash)) {
      const r = await registerFail(db, key, MAX_FAILS_PER_TARGET);
      throw new HttpError(401, r.locked ? "ใส่ PIN เดิมผิดหลายครั้ง ถูกล็อกชั่วคราว 15 นาที" : "PIN เดิมไม่ถูกต้อง");
    }
    await clearFails(db, key);
    const h = await hashPin(next);
    const { error } = await db.from("student_profiles").update({ pin_hash: h.hash, pin_salt: h.salt, pin_iterations: h.iterations, pin_set_at: new Date().toISOString() }).eq("user_id", caller.id);
    if (error) throw new HttpError(500, "บันทึกไม่สำเร็จ");
    await logActivity(db, { actor_id: caller.id, action: "auth.pin_changed", entity_type: "profiles", entity_id: caller.id });
    return json(req, { ok: true });
  }

  void ip;
  throw new HttpError(400, "คำสั่งไม่ถูกต้อง");
});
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

// =====================================================================
// KP devFOUND : Edge Functions — โมดูลกลาง (_shared/mod.ts)
// - CORS / JSON response
// - แฮช PIN ด้วย PBKDF2-SHA256 (เกลือสุ่มต่อผู้ใช้)
// - ค้นหา/ตรวจรหัสบุคลากรด้วย HMAC-SHA256 + pepper (CODE_PEPPER)
// - จำกัดการลองผิด (auth_attempts)
// - สร้างเซสชัน Supabase จริง (magiclink token_hash) หลังตรวจสอบสำเร็จ
// - บันทึกประวัติ (ไม่บันทึกรหัสผ่าน/PIN/รหัสใดๆ)
// =====================================================================
import { createClient, SupabaseClient } from "npm:@supabase/supabase-js@2";

export const SUPABASE_URL = Deno.env.get("SUPABASE_URL") ?? "";
const SERVICE_KEY = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY") ?? "";
const PEPPER = Deno.env.get("CODE_PEPPER") ?? "";
const ALLOWED_ORIGINS = (Deno.env.get("ALLOWED_ORIGINS") ?? "*").split(",").map((s) => s.trim()).filter(Boolean);
const EMAIL_DOMAIN = Deno.env.get("AUTH_EMAIL_DOMAIN") ?? "kpdevfound.invalid";

export const PBKDF2_ITERATIONS = 120_000;
export const MAX_FAILS_PER_TARGET = 5;      // ผิดครบ 5 ครั้ง → ล็อก
export const MAX_FAILS_PER_IP = 150;        // ต่อ IP ในหน้าต่างเวลา (สูงไว้เพราะทั้งโรงเรียนอาจใช้ IP เดียวกันผ่าน NAT)
export const MAX_FAILS_GLOBAL_STAFF = 300;  // รวมทุก IP สำหรับการเดารหัสบุคลากร
export const WINDOW_SECONDS = 15 * 60;
export const LOCK_SECONDS = 15 * 60;

export type Db = SupabaseClient;

export function adminClient(): Db {
  if (!SUPABASE_URL || !SERVICE_KEY) throw new HttpError(500, "ยังไม่ได้ตั้งค่า SUPABASE_URL / SERVICE ROLE KEY ของ Edge Function");
  return createClient(SUPABASE_URL, SERVICE_KEY, { auth: { persistSession: false, autoRefreshToken: false } });
}

// ---------- HTTP ----------
export class HttpError extends Error {
  status: number; extra?: Record<string, unknown>;
  constructor(status: number, message: string, extra?: Record<string, unknown>) { super(message); this.status = status; this.extra = extra; }
}

export function corsHeaders(req: Request): Record<string, string> {
  const origin = req.headers.get("origin") ?? "";
  const allow = ALLOWED_ORIGINS.includes("*") ? "*" : (ALLOWED_ORIGINS.includes(origin) ? origin : ALLOWED_ORIGINS[0] ?? "");
  return {
    "Access-Control-Allow-Origin": allow,
    "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type, x-bootstrap-secret",
    "Access-Control-Allow-Methods": "POST, OPTIONS",
    "Vary": "Origin",
  };
}

export function json(req: Request, body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: { ...corsHeaders(req), "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" } });
}

export function serve(handler: (req: Request, db: Db) => Promise<Response>) {
  Deno.serve(async (req) => {
    if (req.method === "OPTIONS") return new Response("ok", { headers: corsHeaders(req) });
    try {
      if (req.method !== "POST") throw new HttpError(405, "ต้องเรียกด้วยวิธี POST");
      return await handler(req, adminClient());
    } catch (e) {
      if (e instanceof HttpError) return json(req, { error: e.message, ...(e.extra ?? {}) }, e.status);
      console.error("unhandled", e instanceof Error ? e.message : e);   // ไม่พิมพ์ข้อมูลผู้ใช้
      return json(req, { error: "เกิดข้อผิดพลาดภายในระบบ กรุณาลองใหม่อีกครั้ง" }, 500);
    }
  });
}

export async function readBody(req: Request): Promise<Record<string, unknown>> {
  try {
    const b = await req.json();
    if (b && typeof b === "object" && !Array.isArray(b)) return b as Record<string, unknown>;
  } catch { /* ignore */ }
  throw new HttpError(400, "ข้อมูลที่ส่งมาไม่ถูกต้อง");
}

export function clientIp(req: Request): string {
  const xf = req.headers.get("x-forwarded-for");
  return (req.headers.get("cf-connecting-ip") ?? (xf ? xf.split(",")[0].trim() : "") ?? "unknown") || "unknown";
}

// ---------- รูปแบบรหัส ----------
export const isStudentId = (s: string) => /^[0-9]{5}$/.test(s);
export const isStaffCode = (s: string) => /^[A-Za-z0-9]{5}$/.test(s) && /[A-Za-z]/.test(s);   // ต้องมีตัวอักษร เพื่อไม่ชนกับเลขประจำตัวนักเรียน
export const isPin = (s: string) => /^[0-9]{6}$/.test(s);
export function weakPin(pin: string): boolean {
  return /^(\d)\1{5}$/.test(pin) || pin === "123456" || pin === "654321" || pin === "012345";
}
export const str = (v: unknown, max = 200): string => (typeof v === "string" ? v.trim().slice(0, max) : "");

// ---------- เข้ารหัส ----------
const enc = new TextEncoder();
const b64e = (u: Uint8Array) => btoa(String.fromCharCode(...u));
const b64d = (s: string) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
const hex = (u: Uint8Array) => Array.from(u).map((b) => b.toString(16).padStart(2, "0")).join("");

export async function hashPin(pin: string, saltB64?: string, iterations = PBKDF2_ITERATIONS) {
  const salt = saltB64 ? b64d(saltB64) : crypto.getRandomValues(new Uint8Array(16));
  const key = await crypto.subtle.importKey("raw", enc.encode(pin), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt, iterations }, key, 256);
  return { hash: b64e(new Uint8Array(bits)), salt: b64e(salt), iterations };
}

export function timingSafeEqual(a: string, b: string): boolean {
  const x = enc.encode(a), y = enc.encode(b);
  let diff = x.length ^ y.length;
  for (let i = 0; i < Math.max(x.length, y.length); i++) diff |= (x[i] ?? 0) ^ (y[i] ?? 0);
  return diff === 0;
}

export async function hmac(value: string): Promise<string> {
  if (PEPPER.length < 16) throw new HttpError(500, "ยังไม่ได้ตั้งค่า CODE_PEPPER (อย่างน้อย 16 ตัวอักษร) ใน Edge Function Secrets");
  const key = await crypto.subtle.importKey("raw", enc.encode(PEPPER), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return hex(new Uint8Array(await crypto.subtle.sign("HMAC", key, enc.encode(value))));
}
export const staffLookup = (code: string) => hmac("staff:" + code.toUpperCase());
export const attemptKeyStudent = async (studentId: string) => "sid:" + (await hmac("sid:" + studentId)).slice(0, 32);

export function generateStaffCode(): string {
  const alphabet = "ABCDEFGHJKMNPQRSTUVWXYZ23456789";
  for (;;) {
    const b = crypto.getRandomValues(new Uint8Array(5));
    const code = Array.from(b).map((x) => alphabet[x % alphabet.length]).join("");
    if (isStaffCode(code)) return code;
  }
}
const randomPassword = () => b64e(crypto.getRandomValues(new Uint8Array(36)));

// ---------- จำกัดการลองผิด ----------
export async function lockedSeconds(db: Db, key: string): Promise<number> {
  const { data } = await db.from("auth_attempts").select("locked_until").eq("key", key).maybeSingle();
  if (!data?.locked_until) return 0;
  const left = Math.ceil((new Date(data.locked_until).getTime() - Date.now()) / 1000);
  return left > 0 ? left : 0;
}

export async function registerFail(db: Db, key: string, max: number): Promise<{ locked: boolean; remaining: number }> {
  const { data } = await db.from("auth_attempts").select("*").eq("key", key).maybeSingle();
  const now = Date.now();
  let count = 1, first = new Date(now).toISOString(), lockedUntil: string | null = null;
  if (data && now - new Date(data.first_fail_at).getTime() < WINDOW_SECONDS * 1000) {
    count = (data.fail_count ?? 0) + 1; first = data.first_fail_at;
  }
  if (count >= max) lockedUntil = new Date(now + LOCK_SECONDS * 1000).toISOString();
  await db.from("auth_attempts").upsert({ key, fail_count: lockedUntil ? 0 : count, first_fail_at: lockedUntil ? new Date(now).toISOString() : first, locked_until: lockedUntil });
  return { locked: !!lockedUntil, remaining: Math.max(0, max - count) };
}

export async function clearFails(db: Db, key: string) {
  await db.from("auth_attempts").delete().eq("key", key);
}

export function lockMessage(seconds: number): string {
  return `ลองผิดหลายครั้งเกินไป กรุณารอประมาณ ${Math.max(1, Math.ceil(seconds / 60))} นาที แล้วลองใหม่`;
}

// ---------- ประวัติ (ตัดคีย์ละเอียดอ่อนเสมอ) ----------
const SENSITIVE = /(pin|pass|secret|token|code|hash|salt)/i;
export async function logActivity(db: Db, e: { actor_id?: string | null; action: string; entity_type?: string; entity_id?: string; details?: Record<string, unknown> }) {
  let name: string | null = null, role: string | null = null;
  if (e.actor_id) {
    const { data } = await db.from("profiles").select("full_name, role").eq("id", e.actor_id).maybeSingle();
    name = data?.full_name ?? null; role = data?.role ?? null;
  }
  const details: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(e.details ?? {})) if (!SENSITIVE.test(k)) details[k] = v;
  const { error } = await db.from("activity_logs").insert({
    actor_id: e.actor_id ?? null, actor_name: name, actor_role: role, action: e.action,
    entity_type: e.entity_type ?? null, entity_id: e.entity_id ?? null, details,
  });
  if (error) console.error("log failed:", error.message);
}

// ---------- เซสชัน ----------
// หลังตรวจรหัส/PIN ผ่าน เซิร์ฟเวอร์ออก token_hash ให้เบราว์เซอร์ไปแลกเป็นเซสชันจริงด้วย supabase.auth.verifyOtp
// ทำให้ RLS ใช้ auth.uid() ได้จริง โดยไม่ต้องเก็บรหัสผ่านใดๆ ในเบราว์เซอร์
export async function issueSession(db: Db, userId: string) {
  const { data: u, error: ue } = await db.auth.admin.getUserById(userId);
  if (ue || !u?.user?.email) throw new HttpError(500, "ไม่พบบัญชีผู้ใช้ในระบบยืนยันตัวตน");
  const { data, error } = await db.auth.admin.generateLink({ type: "magiclink", email: u.user.email });
  const token = data?.properties?.hashed_token;
  if (error || !token) throw new HttpError(500, "ไม่สามารถสร้างเซสชันได้");
  return { token_hash: token };
}

export async function createAuthUser(db: Db): Promise<string> {
  const email = `u${crypto.randomUUID().replaceAll("-", "")}@${EMAIL_DOMAIN}`;
  const { data, error } = await db.auth.admin.createUser({ email, password: randomPassword(), email_confirm: true });
  if (error || !data?.user) {
    throw new HttpError(500, "สร้างบัญชีในระบบยืนยันตัวตนไม่สำเร็จ" + (error?.message ? ` (${error.message}) — หากเกี่ยวกับอีเมล ให้ตั้งค่า AUTH_EMAIL_DOMAIN` : ""));
  }
  return data.user.id;
}

// ---------- ตรวจผู้เรียก ----------
export interface Caller { id: string; role: "student" | "teacher" | "executive" | "admin"; full_name: string }
export async function getCaller(req: Request, db: Db): Promise<Caller> {
  const auth = req.headers.get("authorization") ?? "";
  const token = auth.toLowerCase().startsWith("bearer ") ? auth.slice(7).trim() : "";
  if (!token) throw new HttpError(401, "กรุณาเข้าสู่ระบบ");
  const { data, error } = await db.auth.getUser(token);
  if (error || !data?.user) throw new HttpError(401, "เซสชันไม่ถูกต้องหรือหมดอายุ");
  const { data: p } = await db.from("profiles").select("id, role, full_name, status").eq("id", data.user.id).maybeSingle();
  if (!p || p.status !== "active") throw new HttpError(403, "บัญชีนี้ไม่มีสิทธิ์ใช้งาน");
  return { id: p.id, role: p.role, full_name: p.full_name };
}

// PV Visual Studio Tracker — Cloudflare Worker API
// Talks to a Turso (libSQL) database. See ../schema.sql for the table layout.
//
// Required secrets (wrangler secret put ...):
//   TURSO_URL          e.g. libsql://your-db-yourorg.turso.io
//   TURSO_AUTH_TOKEN   token from `turso db tokens create <db-name>`

import { createClient } from "@libsql/client/web";

const TZ = "Africa/Cairo";
const WORK_DAY_SECONDS = 8 * 3600;
const SESSION_DAYS = 30;
const PBKDF2_ITER = 100000;

// ---------------------------------------------------------------- helpers

function corsHeaders() {
  return {
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET,POST,PATCH,DELETE,OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type,Authorization",
  };
}

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json", ...corsHeaders() },
  });
}

function err(message, status = 400) {
  return json({ error: message }, status);
}

function b64(bytes) {
  let s = "";
  const arr = new Uint8Array(bytes);
  for (let i = 0; i < arr.length; i++) s += String.fromCharCode(arr[i]);
  return btoa(s);
}
function unb64(str) {
  const bin = atob(str);
  const arr = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) arr[i] = bin.charCodeAt(i);
  return arr;
}

async function hashSecret(plain, saltBytes) {
  const enc = new TextEncoder();
  const keyMaterial = await crypto.subtle.importKey(
    "raw", enc.encode(plain), "PBKDF2", false, ["deriveBits"]
  );
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", salt: saltBytes, iterations: PBKDF2_ITER, hash: "SHA-256" },
    keyMaterial, 256
  );
  return b64(bits);
}

async function makeSecretHash(plain) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const hash = await hashSecret(plain, salt);
  return `${PBKDF2_ITER}:${b64(salt)}:${hash}`;
}

async function verifySecretHash(plain, stored) {
  if (!stored) return false;
  const [iterStr, saltB64, hashB64] = stored.split(":");
  const salt = unb64(saltB64);
  const enc = new TextEncoder();
  const keyMaterial = await crypto.subtle.importKey(
    "raw", enc.encode(plain), "PBKDF2", false, ["deriveBits"]
  );
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", salt, iterations: parseInt(iterStr, 10), hash: "SHA-256" },
    keyMaterial, 256
  );
  return b64(bits) === hashB64;
}

function newToken() {
  const bytes = crypto.getRandomValues(new Uint8Array(32));
  return Array.from(bytes).map((b) => b.toString(16).padStart(2, "0")).join("");
}

// Cairo-local Y-M-D for "today", and for any Date object.
function cairoParts(date) {
  const fmt = new Intl.DateTimeFormat("en-CA", {
    timeZone: TZ, year: "numeric", month: "2-digit", day: "2-digit", weekday: "short",
  });
  const parts = fmt.formatToParts(date);
  const get = (t) => parts.find((p) => p.type === t).value;
  return { y: get("year"), m: get("month"), d: get("day"), weekday: get("weekday") };
}
function cairoDateStr(date = new Date()) {
  const p = cairoParts(date);
  return `${p.y}-${p.m}-${p.d}`;
}
// Unified "current time, Cairo-local, for display" — was previously
// duplicated as this exact expression 8 separate times throughout the
// file. Accepts an optional Date so call sites that already had one on
// hand (like signIn's `now`) can pass it through, keeping behavior
// byte-for-byte identical to before this cleanup.
function cairoTimeDisplay(date = new Date()) {
  return date.toLocaleTimeString("en-US", { timeZone: TZ, hour: "numeric", minute: "2-digit", hour12: true });
}
function cairoHourMinute(date = new Date()) {
  const fmt = new Intl.DateTimeFormat("en-GB", { timeZone: TZ, hour: "2-digit", minute: "2-digit", hour12: false });
  const parts = fmt.formatToParts(date);
  const get = (t) => Number(parts.find((p) => p.type === t).value);
  return { hour: get("hour"), minute: get("minute") };
}
// Casual/annual leave quotas are fixed system-wide constants (not per
// employee) — the employees.casual_balance/annual_balance columns now
// track how many days the employee has ALREADY USED, and remaining is
// always computed as quota - used. Sick leave has no quota at all.
const LEAVE_QUOTAS = { casual: 6, annual: 15 };

function leaveBalanceField(type) {
  if (type === "casual") return "casual_balance";
  if (type === "sick") return "sick_balance";
  return "annual_balance";
}
function leaveExtraField(type) {
  if (type === "casual") return "casual_extra_used";
  if (type === "annual") return "annual_extra_used";
  return null; // sick has no quota, no extra field needed
}

function isWeekendStr(dateStr) {
  // dateStr = YYYY-MM-DD, treat as a Cairo calendar date (noon avoids DST edge issues)
  const d = new Date(dateStr + "T12:00:00Z");
  const p = cairoParts(d);
  return p.weekday === "Fri" || p.weekday === "Sat";
}
// From November 2026 the old automatic "x2 on weekly-off / official-holiday
// days" rule is retired. A day worked on such a date now counts like any
// other worked day (x1) unless an admin decides it is a "double" day via a
// holiday-work request. Dates BEFORE this cut-off keep the legacy automatic
// x2 exactly as before, so every older month's report stays unchanged.
const HOLIDAY_RULE_START = "2026-11-01";

// Is this calendar date a weekly-off day or an official holiday? Weekly off
// wins if both apply (matches the report's own precedence).
async function holidayWorkKind(db, dateStr) {
  if (isWeekendStr(dateStr)) return { kind: "weekend", label: null };
  const h = await db.execute({ sql: "SELECT label FROM official_holidays WHERE date = ?", args: [dateStr] });
  if (h.rows[0]) return { kind: "official_holiday", label: h.rows[0].label || null };
  return null;
}

// Every date from startStr to endStr inclusive that isn't a weekly off day —
// this is what actually gets deducted from a leave balance (weekends inside
// a multi-day leave span don't cost the employee anything, same as any
// other week).
function workingDaysInRange(startStr, endStr) {
  const dates = [];
  let cur = startStr;
  let guard = 0;
  while (cur <= endStr && guard < 400) {
    if (!isWeekendStr(cur)) dates.push(cur);
    cur = addDaysToDateStr(cur, 1);
    guard++;
  }
  return dates;
}
function addDaysToDateStr(dateStr, days) {
  const d = new Date(dateStr + "T12:00:00Z");
  d.setUTCDate(d.getUTCDate() + days);
  return cairoDateStr(d);
}
// Trims and collapses internal whitespace, e.g. "  PV   Tracker " -> "PV Tracker"
function normalizeText(s) {
  return String(s || "").trim().replace(/\s+/g, " ");
}
// The full_name uniqueness key is built from a lowercased name so "PV Tracker"
// and "pv tracker" collide as duplicates, while the displayed `name` column
// keeps whatever casing the admin actually typed.
function buildFullName(code, name, category, type, subCode) {
  return code + "_" + name.toLowerCase() + "_" + category + "_" + type + (subCode ? "_" + subCode : "");
}

// Fixed, auto-assigned letter shown to employees ONLY when a (code,name)
// group has more than one active variant — never admin-editable.
const VARIANT_LABEL_MAP = {
  "COM_NEW": "A",
  "COM_SUB": "B",
  "NON-COM_NEW": "C",
  "NON-COM_SUB": "D",
};
function autoSimpleLabel(category, type) {
  return VARIANT_LABEL_MAP[category + "_" + type] || "?";
}
// Egypt REINTRODUCED Daylight Saving Time in 2023 (Law No. 24 of 2023):
// UTC+3 (EEST) from the last Friday of April through the last Thursday of
// October each year, UTC+2 (EET) the rest of the year. A fixed offset is
// no longer correct, so this resolves Cairo's REAL offset for any given
// instant via the actual IANA timezone database (same source the display
// functions above already use correctly), instead of hardcoding a number.
function cairoOffsetHoursForInstant(utcMs) {
  const d = new Date(utcMs);
  const utcHour = d.getUTCHours();
  const parts = new Intl.DateTimeFormat("en-US", { timeZone: TZ, hour: "numeric", hour12: false, hourCycle: "h23" }).formatToParts(d);
  const cairoHourPart = parts.find((p) => p.type === "hour").value;
  let cairoHour = Number(cairoHourPart) % 24; // "24" shows up for midnight with hourCycle h23 in some engines
  let diff = cairoHour - utcHour;
  if (diff < -12) diff += 24;
  if (diff > 12) diff -= 24;
  return diff;
}
function cairoLocalToUtcString(dateStr, hour) {
  return cairoLocalToUtcStringPrecise(dateStr, hour, 0);
}
// Same idea but with minute precision, for editing exact attendance/task times.
function cairoLocalToUtcStringPrecise(dateStr, hour, minute) {
  const [y, m, d] = dateStr.split("-").map(Number);
  const guessMs = Date.UTC(y, m - 1, d, Number(hour), Number(minute) || 0, 0);
  const offsetHours = cairoOffsetHoursForInstant(guessMs);
  const utcMs = guessMs - offsetHours * 3600 * 1000;
  return new Date(utcMs).toISOString().slice(0, 19).replace("T", " ");
}
function cairoDeadlineDisplay(deadlineAt) {
  if (!deadlineAt) return null;
  const d = new Date(deadlineAt + "Z");
  return d.toLocaleString("en-US", { timeZone: TZ, year: "numeric", month: "2-digit", day: "2-digit", hour: "numeric", minute: "2-digit", hour12: true });
}

// Delivery status for a single task: measured against the task's ORIGINAL
// start time is implicit (the deadline itself doesn't move when set later),
// comparing either the actual completion instant or "now" against the
// stored deadline.
// Counts qualifying (non-weekend, non-holiday, non-approved-leave) calendar
// dates strictly AFTER fromDateStr through toDateStr inclusive. Used so the
// "days remaining/overdue" countdown only counts real working days, the
// same way leave balances already do.
function countWorkingDaysStrictlyAfter(fromDateStr, toDateStr, isNonWorkingFn) {
  if (toDateStr <= fromDateStr) {
    // counting backwards (overdue direction): dates after toDateStr through fromDateStr
    let count = 0;
    let cur = addDaysToDateStr(toDateStr, 1);
    let guard = 0;
    while (cur <= fromDateStr && guard < 400) {
      if (!isNonWorkingFn(cur)) count++;
      cur = addDaysToDateStr(cur, 1);
      guard++;
    }
    return count;
  }
  let count = 0;
  let cur = addDaysToDateStr(fromDateStr, 1);
  let guard = 0;
  while (cur <= toDateStr && guard < 400) {
    if (!isNonWorkingFn(cur)) count++;
    cur = addDaysToDateStr(cur, 1);
    guard++;
  }
  return count;
}

// A "delivery evaluation context" — pre-fetches every official holiday and
// every employee's approved leave covering the relevant span ONCE, then
// hands back a fast isNonWorkingDay(employeeId, dateStr) lookup so we never
// run a query per task.
async function buildDeliveryContext(db, employeeIds, fromDateStr, toDateStr) {
  const [holidayRows, leaveRows] = await Promise.all([
    db.execute({ sql: "SELECT date FROM official_holidays WHERE date BETWEEN ? AND ?", args: [fromDateStr, toDateStr] }),
    employeeIds.length
      ? db.execute({
          sql: `SELECT employee_id, date, end_date FROM leave_requests WHERE status = 'approved'
                AND COALESCE(end_date, date) >= ? AND date <= ? AND employee_id IN (${employeeIds.map(() => "?").join(",")})`,
          args: [fromDateStr, toDateStr, ...employeeIds],
        })
      : Promise.resolve({ rows: [] }),
  ]);
  const holidaySet = new Set(holidayRows.rows.map((r) => r.date));
  const leaveByEmployee = {}; // employeeId -> Set of dateStr
  for (const r of leaveRows.rows) {
    if (!leaveByEmployee[r.employee_id]) leaveByEmployee[r.employee_id] = new Set();
    const end = r.end_date || r.date;
    let cur = r.date;
    let guard = 0;
    while (cur <= end && guard < 400) {
      leaveByEmployee[r.employee_id].add(cur);
      cur = addDaysToDateStr(cur, 1);
      guard++;
    }
  }
  return function isNonWorkingDay(employeeId, dateStr) {
    if (isWeekendStr(dateStr)) return true;
    if (holidaySet.has(dateStr)) return true;
    if (leaveByEmployee[employeeId] && leaveByEmployee[employeeId].has(dateStr)) return true;
    return false;
  };
}

const DELIVERY_BUFFER_SECONDS = 6 * 3600; // ±6h "counts as on-time" window around the deadline

function computeDeliveryStatus(task, actualEndMs, nowMs, isNonWorkingDay) {
  if (task.no_deadline_needed) return { status: "no_deadline_needed" };
  if (!task.deadline_at) return { status: "no_deadline" };
  const deadlineMs = new Date(task.deadline_at + "Z").getTime();
  const deadlineDateStr = task.deadline_at.slice(0, 10);
  const isCompleted = !!task.end_time;
  const deadlineOnNonWorkingDay = isNonWorkingDay(task.employee_id, deadlineDateStr);

  if (isCompleted) {
    if (actualEndMs === null) return { status: "no_deadline" };
    const deltaSeconds = Math.floor((actualEndMs - deadlineMs) / 1000); // negative = early
    let status;
    if (deltaSeconds < -DELIVERY_BUFFER_SECONDS) status = "on_time";
    else if (deltaSeconds > DELIVERY_BUFFER_SECONDS) status = "late";
    else status = "on_time_buffer"; // within the 6h window either side — yellow
    return {
      status, deadline_at: task.deadline_at, deadline_display: cairoDeadlineDisplay(task.deadline_at),
      delta_seconds: deltaSeconds, delay_seconds: Math.max(0, deltaSeconds), deadline_on_non_working_day: deadlineOnNonWorkingDay,
      actual_delivery_display: cairoDeadlineDisplay(new Date(actualEndMs).toISOString().slice(0, 19)),
    };
  }

  const todayStr = new Date(nowMs).toISOString().slice(0, 10); // fine at day granularity for this purpose
  if (nowMs <= deadlineMs) {
    const workingDays = countWorkingDaysStrictlyAfter(todayStr, deadlineDateStr, (d) => isNonWorkingDay(task.employee_id, d));
    return {
      status: "in_progress", deadline_at: task.deadline_at, deadline_display: cairoDeadlineDisplay(task.deadline_at),
      remaining_seconds: Math.floor((deadlineMs - nowMs) / 1000), remaining_working_days: workingDays, deadline_on_non_working_day: deadlineOnNonWorkingDay,
    };
  }
  const workingDaysOver = countWorkingDaysStrictlyAfter(todayStr, deadlineDateStr, (d) => isNonWorkingDay(task.employee_id, d));
  return {
    status: "overdue", deadline_at: task.deadline_at, deadline_display: cairoDeadlineDisplay(task.deadline_at),
    overdue_seconds: Math.floor((nowMs - deadlineMs) / 1000), overdue_working_days: workingDaysOver, deadline_on_non_working_day: deadlineOnNonWorkingDay,
  };
}

// Attaches a `delivery` object to every task, using each task's segments
// (already attached) to find the actual completion instant for finished
// tasks. Now async: it pre-fetches holidays/leave once for the whole batch
// so the "days remaining" countdown reflects real working days.
async function attachDeliveryStatus(db, tasks) {
  const nowMs = Date.now();
  const relevantTasks = tasks.filter((t) => t.deadline_at);
  if (!relevantTasks.length) {
    return tasks.map((t) => ({ ...t, delivery: { status: t.no_deadline_needed ? "no_deadline_needed" : "no_deadline" } }));
  }

  const employeeIds = [...new Set(relevantTasks.map((t) => t.employee_id))];
  let minDate = new Date(nowMs).toISOString().slice(0, 10);
  let maxDate = minDate;
  for (const t of relevantTasks) {
    const dDate = t.deadline_at.slice(0, 10);
    if (dDate < minDate) minDate = dDate;
    if (dDate > maxDate) maxDate = dDate;
  }
  const isNonWorkingDay = await buildDeliveryContext(db, employeeIds, minDate, maxDate);

  return tasks.map((t) => {
    let actualEndMs = null;
    if (t.end_time && t.segments && t.segments.length) {
      const last = t.segments[t.segments.length - 1];
      if (last.ended_at) actualEndMs = new Date(last.ended_at + "Z").getTime();
    }
    return { ...t, delivery: computeDeliveryStatus(t, actualEndMs, nowMs, isNonWorkingDay) };
  });
}

function taskProjectDisplay(proj) {
  return proj.code + " - " + proj.name + (proj.simple_label ? " (" + proj.simple_label + ")" : "");
}
function daysInMonth(year, month) {
  return new Date(year, month, 0).getDate(); // month is 1-indexed here
}

function calcAge(birthDateStr) {
  if (!birthDateStr) return null;
  const today = cairoParts(new Date());
  const [by, bm, bd] = birthDateStr.split("-").map(Number);
  let age = Number(today.y) - by;
  const beforeBirthdayThisYear = (Number(today.m) < bm) || (Number(today.m) === bm && Number(today.d) < bd);
  if (beforeBirthdayThisYear) age--;
  return age;
}

function isBirthdayToday(birthDateStr) {
  if (!birthDateStr) return false;
  const today = cairoParts(new Date());
  const [, bm, bd] = birthDateStr.split("-").map(Number);
  return Number(today.m) === bm && Number(today.d) === bd;
}

function daysUntilBirthday(birthDateStr) {
  if (!birthDateStr) return null;
  const today = cairoParts(new Date());
  const [, bm, bd] = birthDateStr.split("-").map(Number);
  const todayYmd = `${today.y}-${String(today.m).padStart(2,"0")}-${String(today.d).padStart(2,"0")}`;
  let nextYear = Number(today.y);
  let candidate = `${nextYear}-${String(bm).padStart(2,"0")}-${String(bd).padStart(2,"0")}`;
  if (candidate < todayYmd) { nextYear += 1; candidate = `${nextYear}-${String(bm).padStart(2,"0")}-${String(bd).padStart(2,"0")}`; }
  const todayMs = new Date(todayYmd + "T12:00:00Z").getTime();
  const candMs = new Date(candidate + "T12:00:00Z").getTime();
  return Math.round((candMs - todayMs) / 86400000);
}

function hourlyRate(emp) {
  const salary = Number(emp.monthly_salary) || 0;
  const days = Number(emp.work_days_per_month) || 0;
  const dayHours = Number(emp.daily_work_hours) || 8;
  if (salary <= 0 || days <= 0 || dayHours <= 0) return 0;
  return salary / (days * dayHours);
}

function requireFields(body, fields) {
  for (const f of fields) {
    if (body[f] === undefined || body[f] === null || body[f] === "") {
      return f;
    }
  }
  return null;
}

// ---------------------------------------------------------------- auth

async function getAuthedEmployee(req, db) {
  const authHeader = req.headers.get("Authorization") || "";
  const token = authHeader.startsWith("Bearer ") ? authHeader.slice(7) : null;
  if (!token) return null;
  const res = await db.execute({
    sql: `SELECT e.* FROM sessions s JOIN employees e ON e.id = s.employee_id
          WHERE s.token = ? AND s.expires_at > datetime('now')`,
    args: [token],
  });
  return res.rows[0] || null;
}

function publicEmployee(e) {
  const casualSystemUsed = Number(e.casual_balance) || 0;
  const annualSystemUsed = Number(e.annual_balance) || 0;
  const casualExtraUsed = Number(e.casual_extra_used) || 0;
  const annualExtraUsed = Number(e.annual_extra_used) || 0;
  return {
    id: e.id, emp_code: e.emp_code, name: e.name, phone: e.phone,
    title: e.title, dept: e.dept, avatar_url: e.avatar_url, role: e.role,
    // Combined total used (system-tracked + manual pre-system adjustment) —
    // this is what every existing "remaining = quota - used" calculation
    // and display already reads, so it stays accurate everywhere for free.
    casual_balance: casualSystemUsed + casualExtraUsed,
    annual_balance: annualSystemUsed + annualExtraUsed,
    sick_balance: e.sick_balance,
    // Raw breakdown, only for the Salary Settings admin form.
    casual_system_used: casualSystemUsed, annual_system_used: annualSystemUsed,
    casual_extra_used: casualExtraUsed, annual_extra_used: annualExtraUsed,
    birth_date: e.birth_date || null, age: calcAge(e.birth_date),
    is_probation: !!e.is_probation,
    is_birthday_today: isBirthdayToday(e.birth_date),
  };
}

// The employee's "current" salary is never read directly off the employees
// row — it's always resolved fresh from salary_history for TODAY's actual
// calendar month. This is what makes a scheduled future raise apply itself
// automatically the instant its month starts: there's no stored value that
// needs updating, so there's nothing that can go stale or be forgotten.
async function getCurrentSalaryMap(db, employeeIds) {
  const nowMonth = cairoDateStr().slice(0, 7);
  if (!employeeIds.length) return {};
  const placeholders = employeeIds.map(() => "?").join(",");
  const res = await db.execute({
    sql: `SELECT * FROM salary_history WHERE employee_id IN (${placeholders}) ORDER BY employee_id ASC, effective_month ASC`,
    args: employeeIds,
  });
  const byEmployee = {};
  for (const r of res.rows) { (byEmployee[r.employee_id] = byEmployee[r.employee_id] || []).push(r); }
  const map = {};
  for (const id of employeeIds) {
    const history = byEmployee[id];
    if (!history || !history.length) { map[id] = null; continue; }
    let best = history[0];
    for (const h of history) { if (h.effective_month <= nowMonth) best = h; else break; }
    map[id] = { monthly_salary: best.monthly_salary, work_days_per_month: best.work_days_per_month, daily_work_hours: best.daily_work_hours };
  }
  return map;
}

function adminEmployeeView(e, currentSalary) {
  const salaryInfo = currentSalary || { monthly_salary: e.monthly_salary, work_days_per_month: e.work_days_per_month, daily_work_hours: e.daily_work_hours };
  return {
    ...publicEmployee(e),
    monthly_salary: Number(salaryInfo.monthly_salary) || 0,
    work_days_per_month: Number(salaryInfo.work_days_per_month) || 0,
    daily_work_hours: Number(salaryInfo.daily_work_hours) || 8,
    hourly_rate: +hourlyRate(salaryInfo).toFixed(2),
    is_active: !!e.is_active,
    deactivated_at: e.deactivated_at || null,
    deactivated_by_name: e.deactivated_by_name || null,
  };
}

// ---------------------------------------------------------------- main

export default {
  async fetch(req, env) {
    if (req.method === "OPTIONS") {
      return new Response(null, { headers: corsHeaders() });
    }

    const db = createClient({ url: env.TURSO_URL, authToken: env.TURSO_AUTH_TOKEN });
    const url = new URL(req.url);
    const path = url.pathname.replace(/\/+$/, "") || "/";
    const method = req.method;

    let body = {};
    if (method === "POST" || method === "PATCH" || method === "DELETE") {
      try { body = await req.json(); } catch { body = {}; }
    }

    try {
      // ---------- public auth routes ----------
      if (path === "/api/register" && method === "POST") return await register(db, body);
      if (path === "/api/login" && method === "POST") return await login(db, body);
      if (path === "/api/recover/step1" && method === "POST") return await recoverStep1(db, body);
      if (path === "/api/recover/step2" && method === "POST") return await recoverStep2(db, body);
      if (path === "/api/recover/step3" && method === "POST") return await recoverStep3(db, body);

      // ---------- everything below requires auth ----------
      const me = await getAuthedEmployee(req, db);
      if (!me) return err("Unauthorized", 401);

      if (path === "/api/me" && method === "GET") return json(publicEmployee(me));
      if (path === "/api/notifications/check" && method === "POST") {
        await runDeadlineChecks(db, me.id);
        if (me.role === "admin") await runAdminWideChecks(db);
        return json({ ok: true });
      }
      if (path === "/api/me/avatar" && method === "PATCH") return await updateAvatar(db, me, body);
      if (path === "/api/me/profile" && method === "PATCH") return await updateProfile(db, me, body);
      if (path === "/api/logout" && method === "POST") return await logout(req, db);

      if (path === "/api/attendance/sign-in" && method === "POST") return await signIn(db, me);
      if (path === "/api/attendance/sign-out" && method === "POST") return await signOut(db, me);
      if (path === "/api/attendance/today" && method === "GET") return await attendanceToday(db, me);

      if (path === "/api/breaks" && method === "POST") return await addBreak(db, me, body);
      if (path === "/api/breaks/start" && method === "POST") return await startBreak(db, me);
      const breakEndMatch = path.match(/^\/api\/breaks\/(\d+)\/end$/);
      if (breakEndMatch && method === "PATCH") return await endBreak(db, me, Number(breakEndMatch[1]));
      if (path === "/api/breaks/today" && method === "GET") return await breaksToday(db, me);

      if (path === "/api/notifications" && method === "GET") {
        const limit = Math.min(Number(url.searchParams.get("limit")) || 30, 100);
        const audience = url.searchParams.get("audience") === "admin" ? "admin" : "personal";
        const [listRes, personalUnreadRes, adminUnreadRes] = await Promise.all([
          db.execute({ sql: "SELECT * FROM notifications WHERE recipient_id = ? AND audience = ? ORDER BY created_at DESC LIMIT ?", args: [me.id, audience, limit] }),
          db.execute({ sql: "SELECT COUNT(*) as c FROM notifications WHERE recipient_id = ? AND audience = 'personal' AND is_read = 0", args: [me.id] }),
          db.execute({ sql: "SELECT COUNT(*) as c FROM notifications WHERE recipient_id = ? AND audience = 'admin' AND is_read = 0", args: [me.id] }),
        ]);
        return json({
          notifications: listRes.rows,
          unread_count: audience === "admin" ? Number(adminUnreadRes.rows[0].c) : Number(personalUnreadRes.rows[0].c),
          personal_unread_count: Number(personalUnreadRes.rows[0].c),
          admin_unread_count: Number(adminUnreadRes.rows[0].c),
        });
      }
      const notifReadMatch = path.match(/^\/api\/notifications\/(\d+)\/read$/);
      if (notifReadMatch && method === "POST") {
        await db.execute({ sql: "UPDATE notifications SET is_read = 1 WHERE id = ? AND recipient_id = ?", args: [Number(notifReadMatch[1]), me.id] });
        return json({ ok: true });
      }
      const notifDeleteMatch = path.match(/^\/api\/notifications\/(\d+)$/);
      if (notifDeleteMatch && method === "DELETE") {
        await db.execute({ sql: "DELETE FROM notifications WHERE id = ? AND recipient_id = ?", args: [Number(notifDeleteMatch[1]), me.id] });
        return json({ ok: true });
      }
      if (path === "/api/notifications/read-all" && method === "POST") {
        const audience = url.searchParams.get("audience") === "admin" ? "admin" : "personal";
        await db.execute({ sql: "UPDATE notifications SET is_read = 1 WHERE recipient_id = ? AND audience = ? AND is_read = 0", args: [me.id, audience] });
        return json({ ok: true });
      }
      if (path === "/api/notifications/clear-all" && method === "POST") {
        const audience = url.searchParams.get("audience") === "admin" ? "admin" : "personal";
        await db.execute({ sql: "DELETE FROM notifications WHERE recipient_id = ? AND audience = ?", args: [me.id, audience] });
        return json({ ok: true });
      }

      if (path === "/api/tasks" && method === "POST") return await addTask(db, me, body);
      if (path === "/api/tasks/today" && method === "GET") return await tasksToday(db, me);
      if (path === "/api/tasks/list" && method === "GET") return await tasksByDate(db, me, url.searchParams.get("date") || cairoDateStr());
      if (path === "/api/tasks/list-by-month" && method === "GET") return await tasksByMonth(db, me, url.searchParams.get("month"));
      if (path === "/api/tasks/active" && method === "GET") return await activeTasks(db, me);
      if (path === "/api/tasks/paused" && method === "GET") return await pausedTasksList(db, me);
      const taskEndMatch = path.match(/^\/api\/tasks\/(\d+)\/end$/);
      if (taskEndMatch && method === "PATCH") return await endTask(db, me, Number(taskEndMatch[1]), body);
      const taskPauseMatch = path.match(/^\/api\/tasks\/(\d+)\/pause$/);
      if (taskPauseMatch && method === "PATCH") return await pauseTask(db, me, Number(taskPauseMatch[1]));
      const taskResumeMatch = path.match(/^\/api\/tasks\/(\d+)\/resume$/);
      if (taskResumeMatch && method === "PATCH") return await resumeTask(db, me, Number(taskResumeMatch[1]));
      const taskLongPauseMatch = path.match(/^\/api\/tasks\/(\d+)\/long-pause$/);
      if (taskLongPauseMatch && method === "PATCH") return await longPauseTask(db, me, Number(taskLongPauseMatch[1]), body);
      const taskDeadlineReqMatch = path.match(/^\/api\/tasks\/(\d+)\/request-deadline-change$/);
      if (taskDeadlineReqMatch && method === "POST") return await requestDeadlineChange(db, me, Number(taskDeadlineReqMatch[1]), body, "manual");
      const taskResumeReqMatch = path.match(/^\/api\/tasks\/(\d+)\/request-resume$/);
      if (taskResumeReqMatch && method === "POST") return await requestResumeFinishedTask(db, me, Number(taskResumeReqMatch[1]), body);
      if (path === "/api/deadline-requests/mine" && method === "GET") return await myDeadlineRequests(db, me, url.searchParams.get("month"));
      const attachUploadMatch = path.match(/^\/api\/requests\/(leave|financial|offclock|permission)\/(\d+)\/attachment$/);
      if (attachUploadMatch && method === "POST") return await uploadRequestAttachment(db, me, attachUploadMatch[1], Number(attachUploadMatch[2]), body);
      const attachListMatch = path.match(/^\/api\/requests\/(leave|financial|offclock|permission)\/(\d+)\/attachments$/);
      if (attachListMatch && method === "GET") return await listMyRequestAttachments(db, me, attachListMatch[1], Number(attachListMatch[2]));
      const attachByIdMatch = path.match(/^\/api\/attachments\/(\d+)$/);
      if (attachByIdMatch && method === "GET") return await getAttachmentById(db, me, Number(attachByIdMatch[1]));
      if (attachByIdMatch && method === "DELETE") return await deleteAttachmentById(db, me, Number(attachByIdMatch[1]));
      const ownReqMatch = path.match(/^\/api\/requests\/(leave|financial|offclock|permission)\/(\d+)$/);
      if (ownReqMatch && method === "PATCH") return await editOwnPendingRequest(db, me, ownReqMatch[1], Number(ownReqMatch[2]), body);
      if (ownReqMatch && method === "DELETE") return await deleteOwnPendingRequest(db, me, ownReqMatch[1], Number(ownReqMatch[2]));
      const taskEditMatch = path.match(/^\/api\/tasks\/(\d+)$/);
      if (taskEditMatch && method === "PATCH") return await editTask(db, me, Number(taskEditMatch[1]), body, env);

      if (path === "/api/projects" && method === "GET") return await listProjects(db);

      if (path === "/api/leave-requests" && method === "POST") return await requestLeave(db, me, body);
      if (path === "/api/leave-requests/mine" && method === "GET") return await myLeaveRequests(db, me, url.searchParams.get("month"));

      if (path === "/api/financial-requests" && method === "POST") return await requestFinancial(db, me, body);
      if (path === "/api/financial-requests/mine" && method === "GET") return await myFinancialRequests(db, me, url.searchParams.get("month"));

      if (path === "/api/offclock-requests" && method === "POST") return await requestOffclock(db, me, body);
      if (path === "/api/offclock-requests/mine" && method === "GET") return await myOffclockRequests(db, me, url.searchParams.get("month"));

      if (path === "/api/permission-requests" && method === "POST") return await requestPermission(db, me, body);
      if (path === "/api/permission-requests/mine" && method === "GET") return await myPermissionRequests(db, me, url.searchParams.get("month"));

      if (path === "/api/official-holidays" && method === "GET") {
        return await officialHolidays(db, url.searchParams.get("month"));
      }
      if (path === "/api/penalties/mine" && method === "GET") return await myPenalties(db, me, url.searchParams.get("month"));
      if (path === "/api/bonuses/mine" && method === "GET") return await myBonuses(db, me, url.searchParams.get("month"));
      if (path === "/api/late-arrivals/mine" && method === "GET") return await myLateArrivals(db, me, url.searchParams.get("month"));
      if (path === "/api/notices/mine" && method === "GET") return await myNotices(db, me, url.searchParams.get("month"));

      if (path === "/api/report/mine" && method === "GET") {
        const month = url.searchParams.get("month"); // YYYY-MM
        return await monthlyReport(db, me.id, month);
      }

      // ---------- admin only ----------
      if (path.startsWith("/api/admin/")) {
        if (me.role !== "admin") return err("Forbidden", 403);
        return await handleAdmin(db, me, path, method, body, url, env);
      }

      return err("Not found", 404);
    } catch (e) {
      return err("Server error: " + (e && e.message ? e.message : String(e)), 500);
    }
  },
};

// ---------------------------------------------------------------- auth handlers

async function register(db, body) {
  const missing = requireFields(body, ["emp_code", "name", "phone", "password", "title", "dept", "secret_q", "secret_a", "birth_date"]);
  if (missing) return err(`Missing field: ${missing}`);

  const empCode = String(body.emp_code).trim();
  if (!empCode) return err("لازم تدخل رقم كود موظف");

  const existingPhone = await db.execute({ sql: "SELECT id FROM employees WHERE phone = ?", args: [body.phone] });
  if (existingPhone.rows.length) return err("رقم الموبايل مسجل مسبقا", 409);

  const existingCode = await db.execute({ sql: "SELECT id FROM employees WHERE emp_code = ?", args: [empCode] });
  if (existingCode.rows.length) return err("كود الموظف ده مستخدم بالفعل — اختار كود تاني", 409);

  const countRes = await db.execute("SELECT COUNT(*) as c FROM employees");
  const isFirst = Number(countRes.rows[0].c) === 0;

  const passwordHash = await makeSecretHash(body.password);
  const secretAHash = await makeSecretHash(String(body.secret_a).trim().toLowerCase());

  const insert = await db.execute({
    sql: `INSERT INTO employees (emp_code, name, phone, password_hash, title, dept, secret_q, secret_a, birth_date, role, casual_balance, annual_balance, sick_balance)
          VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?) RETURNING *`,
    args: [empCode, body.name, body.phone, passwordHash, body.title, body.dept, body.secret_q, secretAHash, body.birth_date,
           isFirst ? "admin" : "employee", 0, 0, 0],
  });

  return json({ employee: publicEmployee(insert.rows[0]) }, 201);
}

async function login(db, body) {
  const missing = requireFields(body, ["phone", "password"]);
  if (missing) return err(`Missing field: ${missing}`);

  const res = await db.execute({ sql: "SELECT * FROM employees WHERE phone = ?", args: [body.phone] });
  const emp = res.rows[0];
  if (!emp || !(await verifySecretHash(body.password, emp.password_hash))) {
    return err("رقم الموبايل او الباسورد غلط", 401);
  }
  if (!emp.is_active) return err("الحساب ده متعطل، تواصل مع الإدارة", 403);

  const token = newToken();
  const expires = new Date(Date.now() + SESSION_DAYS * 86400000).toISOString();
  await db.execute({
    sql: "INSERT INTO sessions (token, employee_id, expires_at) VALUES (?,?,?)",
    args: [token, emp.id, expires],
  });

  return json({ token, employee: publicEmployee(emp) });
}

async function logout(req, db) {
  const authHeader = req.headers.get("Authorization") || "";
  const token = authHeader.startsWith("Bearer ") ? authHeader.slice(7) : null;
  if (token) await db.execute({ sql: "DELETE FROM sessions WHERE token = ?", args: [token] });
  return json({ ok: true });
}

async function recoverStep1(db, body) {
  const missing = requireFields(body, ["phone"]);
  if (missing) return err("ادخل رقم الموبايل");
  const res = await db.execute({ sql: "SELECT id, secret_q FROM employees WHERE phone = ?", args: [body.phone] });
  const emp = res.rows[0];
  if (!emp) return err("رقم غير موجود", 404);
  return json({ employee_id: emp.id, question: emp.secret_q });
}

async function recoverStep2(db, body) {
  const missing = requireFields(body, ["employee_id", "answer"]);
  if (missing) return err("بيانات ناقصة");
  const res = await db.execute({ sql: "SELECT secret_a FROM employees WHERE id = ?", args: [body.employee_id] });
  const emp = res.rows[0];
  if (!emp) return err("مستخدم غير موجود", 404);
  const ok = await verifySecretHash(String(body.answer).trim().toLowerCase(), emp.secret_a);
  if (!ok) return err("اجابة خاطئة", 401);
  return json({ ok: true });
}

async function recoverStep3(db, body) {
  const missing = requireFields(body, ["employee_id", "answer", "new_password"]);
  if (missing) return err("بيانات ناقصة");
  const res = await db.execute({ sql: "SELECT secret_a FROM employees WHERE id = ?", args: [body.employee_id] });
  const emp = res.rows[0];
  if (!emp) return err("مستخدم غير موجود", 404);
  const ok = await verifySecretHash(String(body.answer).trim().toLowerCase(), emp.secret_a);
  if (!ok) return err("اجابة خاطئة", 401);
  const newHash = await makeSecretHash(body.new_password);
  await db.execute({ sql: "UPDATE employees SET password_hash = ? WHERE id = ?", args: [newHash, body.employee_id] });
  return json({ ok: true });
}

async function updateAvatar(db, me, body) {
  if (!body.avatar_url) return err("Missing avatar_url");
  await db.execute({ sql: "UPDATE employees SET avatar_url = ? WHERE id = ?", args: [body.avatar_url, me.id] });
  return json({ ok: true });
}

async function updateProfile(db, me, body) {
  if (body.birth_date) {
    await db.execute({ sql: "UPDATE employees SET birth_date = ? WHERE id = ?", args: [body.birth_date, me.id] });
  }
  return json({ ok: true });
}

// ---------------------------------------------------------------- attendance

async function signIn(db, me) {
  const today = cairoDateStr();
  const now = new Date();
  const t = cairoTimeDisplay(now);
  const fn = me.name.split(" ")[0];
  const res = await db.execute({
    sql: `INSERT INTO attendance (employee_id, date, action, time, first_name) VALUES (?,?,?,?,?) RETURNING *`,
    args: [me.id, today, "sign_in", t, fn],
  });

  // Late-arrival check: after 11:10 AM Cairo time — log it for admin review
  // (they decide penalize vs excuse; nothing is deducted automatically).
  const { hour, minute } = cairoHourMinute(now);
  const minutesSinceMidnight = hour * 60 + minute;
  let lateArrival = null;
  if (minutesSinceMidnight > 11 * 60 + 10) {
    const existing = await db.execute({
      sql: "SELECT * FROM late_arrivals WHERE employee_id = ? AND date = ?",
      args: [me.id, today],
    });
    if (!existing.rows.length) {
      const laRes = await db.execute({
        sql: `INSERT INTO late_arrivals (employee_id, date, arrival_time) VALUES (?,?,?) RETURNING *`,
        args: [me.id, today, t],
      });
      lateArrival = laRes.rows[0];
      await createNotification(db, me.id, "late_arrival", "اتسجّل تأخير", "وصلت الساعة " + t + " — الإدارة هتراجعها", "attendance", laRes.rows[0].id);
      await notifyAdmins(db, "late_arrival", "تأخير جديد محتاج قرار", fn + " وصل متأخر الساعة " + t, "late_arrival", laRes.rows[0].id);
    } else {
      lateArrival = existing.rows[0];
    }
  }

  // Sign-in on a weekly-off / official-holiday day (from Nov 2026 on): open
  // a request for the admin to decide whether the day counts normally (x1)
  // or double (x2). One request per employee per date. Wrapped so it can
  // NEVER block a sign-in (e.g. if the schema isn't migrated yet).
  let holidayWorkRequest = null;
  try {
    if (today >= HOLIDAY_RULE_START) {
      const hk = await holidayWorkKind(db, today);
      if (hk) {
        const exist = await db.execute({
          sql: "SELECT * FROM holiday_work_requests WHERE employee_id = ? AND date = ?",
          args: [me.id, today],
        });
        if (exist.rows.length) {
          holidayWorkRequest = exist.rows[0];
        } else {
          const ins = await db.execute({
            sql: "INSERT INTO holiday_work_requests (employee_id, date, day_kind, holiday_label) VALUES (?,?,?,?) RETURNING *",
            args: [me.id, today, hk.kind, hk.label],
          });
          holidayWorkRequest = ins.rows[0];
          const dayAr = hk.kind === "weekend" ? "إجازة أسبوعية" : ("إجازة رسمية" + (hk.label ? " (" + hk.label + ")" : ""));
          await createNotification(db, me.id, "holiday_work_request", "حضور في يوم إجازة", "سجّلت حضور في " + dayAr + " — الإدارة هتحدد اليوم يتحسب عادي ولا بيومين", "holiday_work_request", ins.rows[0].id);
          await notifyAdmins(db, "holiday_work_request", "حضور في يوم إجازة محتاج قرار", fn + " سجّل حضور في " + dayAr + " (" + today + ")", "holiday_work_request", ins.rows[0].id);
        }
      }
    }
  } catch (e) { /* non-fatal */ }

  await notifyAdmins(db, "activity_sign_in", "تسجيل حضور", fn + " سجّل حضور الساعة " + t, "attendance", res.rows[0].id);
  return json({ entry: res.rows[0], late_arrival: lateArrival, holiday_work_request: holidayWorkRequest }, 201);
}

async function signOut(db, me) {
  const todayForCheck = cairoDateStr();
  const [openTaskRes, openBreakRes] = await Promise.all([
    db.execute({ sql: "SELECT name FROM tasks WHERE employee_id = ? AND end_time IS NULL AND paused = 0 AND deleted_at IS NULL", args: [me.id] }),
    db.execute({ sql: "SELECT id FROM breaks WHERE employee_id = ? AND date = ? AND end_time IS NULL", args: [me.id, todayForCheck] }),
  ]);
  const openItems = [];
  if (openBreakRes.rows.length) openItems.push("استراحة شغالة");
  for (const t of openTaskRes.rows) openItems.push("تاسك شغال: " + t.name);
  if (openItems.length) {
    return err("لازم تقفل الحاجات دي الأول قبل ما تسجل انصراف: " + openItems.join("، "), 409);
  }

  const today = cairoDateStr();
  const t = cairoTimeDisplay();
  const fn = me.name.split(" ")[0];

  // figure out "worked" for this session, informational only
  const rows = await db.execute({
    sql: "SELECT * FROM attendance WHERE employee_id = ? AND date = ? ORDER BY created_at ASC",
    args: [me.id, today],
  });
  let lastIn = null;
  for (const r of rows.rows) if (r.action === "sign_in") lastIn = r;
  let worked = "";
  if (lastIn) {
    const secs = Math.max(0, Math.floor((Date.now() - new Date(lastIn.created_at + "Z").getTime()) / 1000));
    worked = formatDuration(secs);
  }

  const res = await db.execute({
    sql: `INSERT INTO attendance (employee_id, date, action, time, worked, first_name) VALUES (?,?,?,?,?,?) RETURNING *`,
    args: [me.id, today, "sign_out", t, worked, fn],
  });
  await notifyAdmins(db, "activity_sign_out", "تسجيل انصراف", fn + " سجّل انصراف الساعة " + t + (worked ? " — اشتغل " + worked : ""), "attendance", res.rows[0].id);
  return json({ entry: res.rows[0] }, 201);
}

async function attendanceToday(db, me) {
  const today = cairoDateStr();
  const yesterday = addDaysToDateStr(today, -1);
  const res = await db.execute({
    sql: "SELECT * FROM attendance WHERE employee_id = ? AND date IN (?, ?) ORDER BY created_at ASC",
    args: [me.id, yesterday, today],
  });

  let pendingIn = null;
  for (const r of res.rows) {
    if (r.action === "sign_in") pendingIn = r;
    else if (r.action === "sign_out") pendingIn = null;
  }
  const openFromYesterday = (pendingIn && pendingIn.date !== today) ? pendingIn : null;

  const todayRows = res.rows.filter((r) => r.date === today);
  return json({ entries: todayRows, open_session: openFromYesterday });
}

function formatDuration(s) {
  const h = Math.floor(s / 3600), m = Math.floor((s % 3600) / 60), sec = s % 60;
  return [h, m, sec].map((v) => String(v).padStart(2, "0")).join(":");
}

// ---------------------------------------------------------------- breaks

async function addBreak(db, me, body) {
  const missing = requireFields(body, ["start_time", "end_time", "duration"]);
  if (missing) return err(`Missing field: ${missing}`);
  const today = cairoDateStr();
  const fn = me.name.split(" ")[0];
  const res = await db.execute({
    sql: `INSERT INTO breaks (employee_id, date, start_time, end_time, duration, first_name) VALUES (?,?,?,?,?,?) RETURNING *`,
    args: [me.id, today, body.start_time, body.end_time, body.duration, fn],
  });
  return json({ entry: res.rows[0] }, 201);
}

async function isCurrentlySignedIn(db, employeeId) {
  const today = cairoDateStr();
  const yesterday = addDaysToDateStr(today, -1);
  const res = await db.execute({
    sql: "SELECT * FROM attendance WHERE employee_id = ? AND date IN (?, ?) ORDER BY created_at ASC",
    args: [employeeId, yesterday, today],
  });
  let pendingIn = null;
  for (const r of res.rows) {
    if (r.action === "sign_in") pendingIn = r;
    else if (r.action === "sign_out") pendingIn = null;
  }
  return !!pendingIn;
}

async function startBreak(db, me) {
  if (!(await isCurrentlySignedIn(db, me.id))) {
    return err("لازم تسجل حضور الأول قبل ما تبدأ استراحة", 400);
  }
  const today = cairoDateStr();

  // Guard against duplicate opens (e.g. a retried click after a network
  // hiccup) — if there's already an unfinished break today, just return it
  // instead of creating a second one that would never get closed properly.
  const openRes = await db.execute({
    sql: "SELECT * FROM breaks WHERE employee_id = ? AND date = ? AND end_time IS NULL ORDER BY created_at DESC LIMIT 1",
    args: [me.id, today],
  });
  if (openRes.rows.length) {
    return json({ entry: openRes.rows[0] }, 200);
  }

  const t = cairoTimeDisplay();
  const fn = me.name.split(" ")[0];
  const res = await db.execute({
    sql: `INSERT INTO breaks (employee_id, date, start_time, first_name) VALUES (?,?,?,?) RETURNING *`,
    args: [me.id, today, t, fn],
  });
  await notifyAdmins(db, "activity_break_start", "بدأ استراحة", fn + " بدأ استراحة الساعة " + t, "break", res.rows[0].id);
  return json({ entry: res.rows[0] }, 201);
}

async function endBreak(db, me, breakId) {
  const rows = await db.execute({ sql: "SELECT * FROM breaks WHERE id = ? AND employee_id = ?", args: [breakId, me.id] });
  const brk = rows.rows[0];
  if (!brk) return err("Break not found", 404);
  if (brk.end_time) return err("Break already ended", 409);
  const t = cairoTimeDisplay();
  const dur = Math.max(0, Math.floor((Date.now() - new Date(brk.created_at + "Z").getTime()) / 1000));
  await db.execute({ sql: "UPDATE breaks SET end_time = ?, duration = ? WHERE id = ?", args: [t, dur, breakId] });
  await notifyAdmins(db, "activity_break_end", "خلّص استراحة", me.name.split(" ")[0] + " خلّص استراحة (" + formatDuration(dur) + ")", "break", breakId);
  return json({ ok: true, entry: { ...brk, end_time: t, duration: dur } });
}

async function breaksToday(db, me) {
  const today = cairoDateStr();
  const res = await db.execute({
    sql: "SELECT * FROM breaks WHERE employee_id = ? AND date = ? ORDER BY created_at ASC",
    args: [me.id, today],
  });
  return json({ entries: res.rows });
}

// ---------------------------------------------------------------- tasks

async function isEmployeeSignedIn(db, employeeId) {
  const res = await db.execute({
    sql: "SELECT action FROM attendance WHERE employee_id = ? ORDER BY created_at DESC LIMIT 1",
    args: [employeeId],
  });
  return !!(res.rows[0] && res.rows[0].action === "sign_in");
}

async function addTask(db, me, body) {
  const missing = requireFields(body, ["project_id", "name"]);
  if (missing) return err(`Missing field: ${missing}`);
  if (!(await isEmployeeSignedIn(db, me.id))) return err("لازم تسجل حضور الأول قبل ما تبدأ أي تاسك", 409);
  const projRes = await db.execute({ sql: "SELECT * FROM projects WHERE id = ? AND active = 1", args: [body.project_id] });
  const proj = projRes.rows[0];
  if (!proj) return err("المشروع ده مش موجود أو مش متاح حالياً", 400);

  const today = cairoDateStr();
  const t = cairoTimeDisplay();
  const fn = me.name.split(" ")[0];
  const displayName = taskProjectDisplay(proj);
  const res = await db.execute({
    sql: `INSERT INTO tasks (employee_id, project, project_id, name, description, date, time, start_time, first_name)
          VALUES (?,?,?,?,?,?,?,?,?) RETURNING *`,
    args: [me.id, displayName, proj.id, body.name, body.description || "", today, t, t, fn],
  });
  const task = res.rows[0];
  await db.execute({
    sql: `INSERT INTO task_segments (task_id, employee_id, date, start_display) VALUES (?,?,?,?)`,
    args: [task.id, me.id, today, t],
  });
  await notifyAdmins(db, "activity_task_start", "بدأ تاسك", fn + " بدأ تاسك \"" + body.name + "\" — " + displayName, "task", task.id);
  return json({ task }, 201);
}

async function editTask(db, me, taskId, body, env) {
  if (!pinOkShared(env, body)) return err("كود الأمان غلط", 403);
  const rows = await db.execute({ sql: "SELECT * FROM tasks WHERE id = ?", args: [taskId] });
  const task = rows.rows[0];
  if (!task) return err("Task not found", 404);
  if (task.employee_id !== me.id && me.role !== "admin") return err("Forbidden", 403);

  const fields = [];
  const args = [];
  if (body.name !== undefined) { fields.push("name = ?"); args.push(body.name); }
  if (body.description !== undefined) { fields.push("description = ?"); args.push(body.description); }
  if (body.project_id !== undefined) {
    const projRes = await db.execute({ sql: "SELECT * FROM projects WHERE id = ?", args: [body.project_id] });
    const proj = projRes.rows[0];
    if (!proj) return err("المشروع ده مش موجود", 400);
    fields.push("project_id = ?"); args.push(proj.id);
    fields.push("project = ?"); args.push(taskProjectDisplay(proj));
  }
  if (!fields.length) return err("مفيش حاجة للتعديل");
  args.push(taskId);
  await db.execute({ sql: `UPDATE tasks SET ${fields.join(", ")} WHERE id = ?`, args });
  const updated = await db.execute({ sql: "SELECT * FROM tasks WHERE id = ?", args: [taskId] });
  return json({ task: (await attachDeliveryStatus(db, await attachSegments(db, updated.rows)))[0] });
}

async function pauseTask(db, me, taskId) {
  const rows = await db.execute({ sql: "SELECT * FROM tasks WHERE id = ? AND employee_id = ?", args: [taskId, me.id] });
  const task = rows.rows[0];
  if (!task) return err("Task not found", 404);
  if (task.end_time) return err("التاسك ده خلص بالفعل", 400);
  if (task.paused) return err("التاسك ده متوقف بالفعل", 400);

  const t = cairoTimeDisplay();
  const segRes = await db.execute({ sql: "SELECT * FROM task_segments WHERE task_id = ? AND ended_at IS NULL ORDER BY id DESC LIMIT 1", args: [taskId] });
  if (segRes.rows[0]) {
    await db.execute({ sql: "UPDATE task_segments SET end_display = ?, ended_at = datetime('now') WHERE id = ?", args: [t, segRes.rows[0].id] });
  }
  await db.execute({ sql: "UPDATE tasks SET paused = 1 WHERE id = ?", args: [taskId] });
  const updated = await db.execute({ sql: "SELECT * FROM tasks WHERE id = ?", args: [taskId] });
  return json({ task: (await attachDeliveryStatus(db, await attachSegments(db, updated.rows)))[0] });
}

// "Long pause" — same effect as a regular pause, plus it automatically
// files a deadline-change request (since a long pause usually means the
// current deadline won't be met and needs the admin's attention).
async function longPauseTask(db, me, taskId, body) {
  const pauseResult = await pauseTask(db, me, taskId);
  if (pauseResult.status && pauseResult.status !== 200 && pauseResult.status !== 201) return pauseResult;
  await requestDeadlineChange(db, me, taskId, body, "long_pause");
  return pauseResult;
}

// Files (or re-files) a deadline-change request for a task — stays pending
// until the admin sets a new deadline (approve) or declines it.
async function requestDeadlineChange(db, me, taskId, body, source) {
  const rows = await db.execute({ sql: "SELECT * FROM tasks WHERE id = ? AND employee_id = ?", args: [taskId, me.id] });
  const task = rows.rows[0];
  if (!task) return err("Task not found", 404);
  const existing = await db.execute({
    sql: "SELECT * FROM task_deadline_requests WHERE task_id = ? AND status = 'pending'",
    args: [taskId],
  });
  if (existing.rows.length) return err("فيه طلب تغيير معاد لسه معلق للتاسك ده بالفعل", 409);
  const res = await db.execute({
    sql: `INSERT INTO task_deadline_requests (task_id, employee_id, reason, source) VALUES (?,?,?,?) RETURNING *`,
    args: [taskId, me.id, (body && body.reason) || (source === "long_pause" ? "وقوف طويل — محتاج تأجيل المعاد" : null), source],
  });
  await notifyAdmins(db, "new_request", "طلب تمديد ميعاد جديد", me.name + " طلب تمديد ميعاد تسليم تاسك", "task_deadline_request", res.rows[0].id);
  return json({ request: res.rows[0] }, 201);
}

// Employee asks to reopen a task that's already finished. Stays pending
// until the admin approves (which also sets the new deadline and reopens
// the task as "paused", so the employee's existing RESUME button does the
// rest) or rejects it (task stays finished, nothing changes). Reuses the
// exact same task_deadline_requests table/approval flow as an ordinary
// deadline-change request — just tagged with a different `source` so the
// admin's requests list and the final report can tell them apart.
async function requestResumeFinishedTask(db, me, taskId, body) {
  const rows = await db.execute({ sql: "SELECT * FROM tasks WHERE id = ? AND employee_id = ?", args: [taskId, me.id] });
  const task = rows.rows[0];
  if (!task) return err("Task not found", 404);
  if (!task.end_time) return err("التاسك ده لسه مش منتهي", 400);
  const existing = await db.execute({
    sql: "SELECT * FROM task_deadline_requests WHERE task_id = ? AND status = 'pending'",
    args: [taskId],
  });
  if (existing.rows.length) return err("فيه طلب لسه معلق للتاسك ده بالفعل", 409);
  const res = await db.execute({
    sql: `INSERT INTO task_deadline_requests (task_id, employee_id, reason, source) VALUES (?,?,?,?) RETURNING *`,
    args: [taskId, me.id, (body && body.reason) || null, "resume_finished"],
  });
  await notifyAdmins(db, "new_request", "طلب استكمال تاسك منتهي", me.name + " طلب يكمل الشغل في تاسك خلص بالفعل", "task_deadline_request", res.rows[0].id);
  return json({ request: res.rows[0] }, 201);
}

async function myDeadlineRequests(db, me, monthStr) {
  const res = await db.execute({
    sql: `SELECT tdr.*, t.name as task_name, t.project as project_display FROM task_deadline_requests tdr
          JOIN tasks t ON t.id = tdr.task_id
          WHERE tdr.employee_id = ? AND tdr.requested_at LIKE ? ORDER BY tdr.requested_at DESC`,
    args: [me.id, monthLikePattern(monthStr)],
  });
  return json({ requests: res.rows });
}

const REQUEST_ATTACHMENT_TABLE = { leave: "leave_requests", financial: "financial_requests", offclock: "offclock_requests", permission: "permission_requests" };

// Employee can edit or delete their OWN request — but only while it's still
// 'pending' (untouched by admin). Works uniformly for any request type, so
// a future request type gets this for free by adding one line to the map.
async function deleteOwnPendingRequest(db, me, reqType, reqId) {
  const table = REQUEST_ATTACHMENT_TABLE[reqType];
  if (!table) return err("Invalid request type", 400);
  const cur = await db.execute({ sql: `SELECT * FROM ${table} WHERE id = ? AND employee_id = ?`, args: [reqId, me.id] });
  if (!cur.rows[0]) return err("Request not found", 404);
  if (cur.rows[0].status !== "pending") return err("الطلب ده اتقرر فيه بالفعل، مينفعش تحذفه", 409);
  await db.execute({ sql: "DELETE FROM request_attachments WHERE request_type = ? AND request_id = ?", args: [reqType, reqId] });
  await db.execute({ sql: `DELETE FROM ${table} WHERE id = ?`, args: [reqId] });
  return json({ ok: true });
}

async function editOwnPendingRequest(db, me, reqType, reqId, body) {
  const table = REQUEST_ATTACHMENT_TABLE[reqType];
  if (!table) return err("Invalid request type", 400);
  const cur = await db.execute({ sql: `SELECT * FROM ${table} WHERE id = ? AND employee_id = ?`, args: [reqId, me.id] });
  const existing = cur.rows[0];
  if (!existing) return err("Request not found", 404);
  if (existing.status !== "pending") return err("الطلب ده اتقرر فيه بالفعل، مينفعش تعدله", 409);

  if (reqType === "leave") {
    const type = body.type || existing.type;
    if (!["casual", "annual", "sick"].includes(type)) return err("type must be casual, annual, or sick");
    const date = body.date || existing.date;
    const endDate = body.end_date || (body.date ? date : existing.end_date) || date;
    if (endDate < date) return err("تاريخ النهاية لازم يكون بعد أو يساوي تاريخ البداية");
    const workingDays = workingDaysInRange(date, endDate);
    if (!workingDays.length) return err("الفترة دي كلها جمعة/سبت — مفيش يوم عمل فعلي فيها");
    const overlap = await db.execute({
      sql: `SELECT * FROM leave_requests WHERE employee_id = ? AND id != ? AND status != 'rejected'
            AND date <= ? AND COALESCE(end_date, date) >= ?`,
      args: [me.id, reqId, endDate, date],
    });
    if (overlap.rows.length) return err("فيه طلب إجازة بيتداخل مع الفترة دي بالفعل", 409);
    await db.execute({
      sql: "UPDATE leave_requests SET date = ?, end_date = ?, type = ?, reason = ? WHERE id = ?",
      args: [date, endDate === date ? null : endDate, type, body.reason !== undefined ? body.reason : existing.reason, reqId],
    });
  } else if (reqType === "financial") {
    const amount = body.amount_egp !== undefined ? Number(body.amount_egp) : Number(existing.amount_egp);
    if (!(amount > 0)) return err("المبلغ لازم يكون رقم موجب");
    await db.execute({
      sql: "UPDATE financial_requests SET amount_egp = ?, reason = ? WHERE id = ?",
      args: [amount, body.reason !== undefined ? body.reason : existing.reason, reqId],
    });
  } else if (reqType === "offclock" || reqType === "permission") {
    const date = body.date || existing.date;
    const hours = body.hours !== undefined ? Number(body.hours) : Number(existing.hours);
    if (!(hours > 0)) return err("عدد الساعات لازم يكون رقم موجب");
    await db.execute({
      sql: `UPDATE ${table} SET date = ?, hours = ?, reason = ? WHERE id = ?`,
      args: [date, hours, body.reason !== undefined ? body.reason : existing.reason, reqId],
    });
  }
  const updated = await db.execute({ sql: `SELECT * FROM ${table} WHERE id = ?`, args: [reqId] });
  return json({ request: updated.rows[0] });
}
const MAX_ATTACHMENT_BASE64_CHARS = 4 * 1024 * 1024; // ~3MB actual file size

// Employee attaches a file to their OWN request — works uniformly for any
// request type via the shared request_attachments table, so any future
// request type gets attachment support for free.
const MAX_ATTACHMENTS_PER_REQUEST = 6;

async function uploadRequestAttachment(db, me, reqType, reqId, body) {
  const table = REQUEST_ATTACHMENT_TABLE[reqType];
  const missing = requireFields(body, ["filename", "mimetype", "data_base64"]);
  if (missing) return err(`Missing field: ${missing}`);
  if (body.data_base64.length > MAX_ATTACHMENT_BASE64_CHARS) return err("الملف كبير جداً — الحد الأقصى تقريباً 3 ميجا", 413);
  const own = await db.execute({ sql: `SELECT id FROM ${table} WHERE id = ? AND employee_id = ?`, args: [reqId, me.id] });
  if (!own.rows[0]) return err("Request not found", 404);
  const countRes = await db.execute({ sql: "SELECT COUNT(*) as c FROM request_attachments WHERE request_type = ? AND request_id = ?", args: [reqType, reqId] });
  if (Number(countRes.rows[0].c) >= MAX_ATTACHMENTS_PER_REQUEST) return err(`أقصى عدد مرفقات للطلب الواحد ${MAX_ATTACHMENTS_PER_REQUEST}`, 409);
  const res = await db.execute({
    sql: `INSERT INTO request_attachments (request_type, request_id, filename, mimetype, data_base64, uploaded_by) VALUES (?,?,?,?,?,?) RETURNING id, filename, mimetype, uploaded_at`,
    args: [reqType, reqId, body.filename, body.mimetype, body.data_base64, me.id],
  });
  return json({ attachment: res.rows[0] }, 201);
}

async function listMyRequestAttachments(db, me, reqType, reqId) {
  const table = REQUEST_ATTACHMENT_TABLE[reqType];
  const own = await db.execute({ sql: `SELECT id FROM ${table} WHERE id = ? AND employee_id = ?`, args: [reqId, me.id] });
  if (!own.rows[0]) return err("Request not found", 404);
  const res = await db.execute({ sql: "SELECT id, filename, mimetype, uploaded_at FROM request_attachments WHERE request_type = ? AND request_id = ? ORDER BY id ASC", args: [reqType, reqId] });
  return json({ attachments: res.rows });
}

async function listAdminRequestAttachments(db, reqType, reqId) {
  const res = await db.execute({ sql: "SELECT id, filename, mimetype, uploaded_at FROM request_attachments WHERE request_type = ? AND request_id = ? ORDER BY id ASC", args: [reqType, reqId] });
  return json({ attachments: res.rows });
}

// Fetching/deleting one specific attachment by its own id — works whether
// the request has one attachment or several.
async function getAttachmentById(db, me, attId) {
  const res = await db.execute({ sql: "SELECT * FROM request_attachments WHERE id = ?", args: [attId] });
  const att = res.rows[0];
  if (!att) return err("مفيش مرفق بالرقم ده", 404);
  if (me.role !== "admin") {
    const table = REQUEST_ATTACHMENT_TABLE[att.request_type];
    const own = await db.execute({ sql: `SELECT id FROM ${table} WHERE id = ? AND employee_id = ?`, args: [att.request_id, me.id] });
    if (!own.rows[0]) return err("Not authorized", 403);
  }
  return json({ attachment: att });
}

async function deleteAttachmentById(db, me, attId) {
  const res = await db.execute({ sql: "SELECT * FROM request_attachments WHERE id = ?", args: [attId] });
  const att = res.rows[0];
  if (!att) return err("مفيش مرفق بالرقم ده", 404);
  const table = REQUEST_ATTACHMENT_TABLE[att.request_type];
  const own = await db.execute({ sql: `SELECT * FROM ${table} WHERE id = ? AND employee_id = ?`, args: [att.request_id, me.id] });
  if (!own.rows[0]) return err("Not authorized", 403);
  if (own.rows[0].status !== "pending") return err("الطلب ده اتقرر فيه بالفعل، مينفعش تعدل مرفقاته", 409);
  await db.execute({ sql: "DELETE FROM request_attachments WHERE id = ?", args: [attId] });
  return json({ ok: true });
}

async function resumeTask(db, me, taskId) {
  const rows = await db.execute({ sql: "SELECT * FROM tasks WHERE id = ? AND employee_id = ?", args: [taskId, me.id] });
  const task = rows.rows[0];
  if (!task) return err("Task not found", 404);
  if (task.end_time) return err("التاسك ده خلص بالفعل", 400);
  if (!task.paused) return err("التاسك ده مش متوقف", 400);
  if (!(await isEmployeeSignedIn(db, me.id))) return err("لازم تسجل حضور الأول قبل ما تكمل أي تاسك", 409);

  const today = cairoDateStr();
  const t = cairoTimeDisplay();
  await db.execute({
    sql: `INSERT INTO task_segments (task_id, employee_id, date, start_display) VALUES (?,?,?,?)`,
    args: [taskId, me.id, today, t],
  });
  await db.execute({ sql: "UPDATE tasks SET paused = 0 WHERE id = ?", args: [taskId] });
  const updated = await db.execute({ sql: "SELECT * FROM tasks WHERE id = ?", args: [taskId] });
  return json({ task: (await attachDeliveryStatus(db, await attachSegments(db, updated.rows)))[0] });
}

async function endTask(db, me, taskId, body) {
  const rows = await db.execute({ sql: "SELECT * FROM tasks WHERE id = ? AND employee_id = ?", args: [taskId, me.id] });
  const task = rows.rows[0];
  if (!task) return err("Task not found", 404);
  const t = cairoTimeDisplay();

  const openSegRes = await db.execute({ sql: "SELECT * FROM task_segments WHERE task_id = ? AND ended_at IS NULL ORDER BY id DESC LIMIT 1", args: [taskId] });
  if (openSegRes.rows[0]) {
    await db.execute({ sql: "UPDATE task_segments SET end_display = ?, ended_at = datetime('now') WHERE id = ?", args: [t, openSegRes.rows[0].id] });
  }

  // Total duration = sum of every segment's actual elapsed time (pauses
  // don't count), not just "now minus original start".
  const allSegs = await db.execute({ sql: "SELECT * FROM task_segments WHERE task_id = ?", args: [taskId] });
  let totalSecs = 0;
  for (const s of allSegs.rows) {
    const startMs = new Date(s.created_at + "Z").getTime();
    const endMs = s.ended_at ? new Date(s.ended_at + "Z").getTime() : Date.now();
    if (endMs > startMs) totalSecs += Math.floor((endMs - startMs) / 1000);
  }

  await db.execute({ sql: "UPDATE tasks SET end_time = ?, duration = ?, paused = 0 WHERE id = ?", args: [t, totalSecs, taskId] });
  await notifyAdmins(db, "activity_task_end", "خلّص تاسك", me.name.split(" ")[0] + " خلّص تاسك \"" + task.name + "\" (" + formatDuration(totalSecs) + ")", "task", taskId);
  return json({ ok: true, end_time: t, duration: totalSecs });
}

// Batches segment history (start/pause/resume/end timestamps) onto a list
// of task rows, so the UI can show the full multi-day timeline.
async function attachSegments(db, tasks) {
  if (!tasks.length) return tasks;
  const ids = tasks.map((t) => t.id);
  const placeholders = ids.map(() => "?").join(",");
  const segRes = await db.execute({ sql: `SELECT * FROM task_segments WHERE task_id IN (${placeholders}) ORDER BY id ASC`, args: ids });
  const byTask = {};
  for (const s of segRes.rows) { (byTask[s.task_id] = byTask[s.task_id] || []).push(s); }
  return tasks.map((t) => ({ ...t, segments: byTask[t.id] || [] }));
}

async function tasksToday(db, me) {
  const today = cairoDateStr();
  const res = await db.execute({
    sql: "SELECT * FROM tasks WHERE employee_id = ? AND date = ? AND deleted_at IS NULL ORDER BY created_at ASC",
    args: [me.id, today],
  });
  return json({ tasks: await attachDeliveryStatus(db, await attachSegments(db, res.rows)) });
}

async function tasksByDate(db, me, dateStr) {
  const res = await db.execute({
    sql: "SELECT * FROM tasks WHERE employee_id = ? AND date = ? AND deleted_at IS NULL ORDER BY created_at ASC",
    args: [me.id, dateStr],
  });
  return json({ tasks: await attachDeliveryStatus(db, await attachSegments(db, res.rows)) });
}

async function tasksByMonth(db, me, monthStr) {
  const isAll = monthStr === "all";
  let sql = "SELECT * FROM tasks WHERE employee_id = ? AND deleted_at IS NULL";
  const args = [me.id];
  if (!isAll) { sql += " AND date LIKE ?"; args.push(monthLikePattern(monthStr)); }
  sql += " ORDER BY created_at ASC";
  const res = await db.execute({ sql, args });
  return json({ tasks: await attachDeliveryStatus(db, await attachSegments(db, res.rows)) });
}

// Currently-being-worked tasks (not paused, not ended) — shown regardless
// of which day they started, so a multi-day task never disappears.
async function activeTasks(db, me) {
  const res = await db.execute({
    sql: "SELECT * FROM tasks WHERE employee_id = ? AND end_time IS NULL AND paused = 0 AND deleted_at IS NULL ORDER BY created_at ASC",
    args: [me.id],
  });
  return json({ tasks: await attachDeliveryStatus(db, await attachSegments(db, res.rows)) });
}

// Paused tasks — set aside, not finished, shown regardless of day so the
// employee can resume any of them whenever they get back to it.
async function pausedTasksList(db, me) {
  const res = await db.execute({
    sql: "SELECT * FROM tasks WHERE employee_id = ? AND end_time IS NULL AND paused = 1 AND deleted_at IS NULL ORDER BY created_at ASC",
    args: [me.id],
  });
  return json({ tasks: await attachDeliveryStatus(db, await attachSegments(db, res.rows)) });
}

// Employee-facing project catalog — deduplicated by (code, name); if a group
// has more than one ACTIVE variant, the frontend must show the friendly
// simple_label picker so the exact variant is unambiguous. Single-variant
// groups resolve automatically with no extra step.
async function listProjects(db) {
  const res = await db.execute("SELECT * FROM projects WHERE active = 1 ORDER BY code ASC, name COLLATE NOCASE ASC");
  const groups = {};
  for (const r of res.rows) {
    const key = r.code + "||" + r.name.trim().toLowerCase();
    if (!groups[key]) groups[key] = { code: r.code, name: r.name, variants: [] };
    groups[key].variants.push({ id: r.id, simple_label: r.simple_label });
  }
  return json({ projects: Object.values(groups) });
}

// ---------------------------------------------------------------- leave requests

async function requestLeave(db, me, body) {
  if (me.is_probation) return err("لسه في فترة الاختبار — الإجازات مش متاحة حالياً", 403);
  const missing = requireFields(body, ["date", "type"]);
  if (missing) return err(`Missing field: ${missing}`);
  if (!["casual", "annual", "sick"].includes(body.type)) return err("type must be casual, annual, or sick");

  const endDate = body.end_date || body.date;
  if (endDate < body.date) return err("تاريخ النهاية لازم يكون بعد أو يساوي تاريخ البداية");
  const workingDays = workingDaysInRange(body.date, endDate);
  if (!workingDays.length) return err("الفترة دي كلها جمعة/سبت — مفيش يوم عمل فعلي فيها");

  // No overlap with any existing (pending/approved) request across the
  // WHOLE span, not just the exact start date.
  const existing = await db.execute({
    sql: `SELECT * FROM leave_requests WHERE employee_id = ? AND status != 'rejected'
          AND date <= ? AND COALESCE(end_date, date) >= ?`,
    args: [me.id, endDate, body.date],
  });
  if (existing.rows.length) return err("فيه طلب إجازة بيتداخل مع الفترة دي بالفعل", 409);

  const res = await db.execute({
    sql: `INSERT INTO leave_requests (employee_id, date, end_date, type, note) VALUES (?,?,?,?,?) RETURNING *`,
    args: [me.id, body.date, body.end_date || null, body.type, body.reason || body.note || null],
  });
  await notifyAdmins(db, "new_request", "طلب إجازة جديد", me.name + " قدّم طلب إجازة من " + body.date, "leave_request", res.rows[0].id);
  return json({ request: res.rows[0], working_days: workingDays.length }, 201);
}

async function myLeaveRequests(db, me, monthStr) {
  const month = monthLikePattern(monthStr);
  const res = await db.execute({
    sql: "SELECT *, (SELECT COUNT(*) FROM request_attachments ra WHERE ra.request_type='leave' AND ra.request_id=leave_requests.id) as has_attachment FROM leave_requests WHERE employee_id = ? AND date LIKE ? ORDER BY date DESC",
    args: [me.id, month],
  });
  return json({
    requests: res.rows,
    balance: {
      casual: (Number(me.casual_balance) || 0) + (Number(me.casual_extra_used) || 0),
      annual: (Number(me.annual_balance) || 0) + (Number(me.annual_extra_used) || 0),
      sick: me.sick_balance,
    },
  });
}

// ---------------------------------------------------------------- overtime requests

// ---------------------------------------------------------------- financial requests (مستحقات مالية)

async function requestFinancial(db, me, body) {
  const missing = requireFields(body, ["amount_egp"]);
  if (missing) return err(`Missing field: ${missing}`);
  const amount = Number(body.amount_egp);
  if (!(amount > 0)) return err("المبلغ لازم يكون رقم موجب");

  const res = await db.execute({
    sql: `INSERT INTO financial_requests (employee_id, amount_egp, reason) VALUES (?,?,?) RETURNING *`,
    args: [me.id, amount, body.reason || null],
  });
  await notifyAdmins(db, "new_request", "طلب مالي جديد", me.name + " طلب مستحقات مالية بقيمة " + amount + " EGP", "financial_request", res.rows[0].id);
  return json({ request: res.rows[0] }, 201);
}

async function myFinancialRequests(db, me, monthStr) {
  const month = monthLikePattern(monthStr);
  const res = await db.execute({
    sql: "SELECT *, (SELECT COUNT(*) FROM request_attachments ra WHERE ra.request_type='financial' AND ra.request_id=financial_requests.id) as has_attachment FROM financial_requests WHERE employee_id = ? AND requested_at LIKE ? ORDER BY requested_at DESC",
    args: [me.id, month],
  });
  return json({ requests: res.rows });
}

// ---------------------------------------------------------------- off-clock hours (ساعات خارج البصمة)

async function requestOffclock(db, me, body) {
  const missing = requireFields(body, ["date", "hours"]);
  if (missing) return err(`Missing field: ${missing}`);
  const hours = Number(body.hours);
  if (!(hours > 0)) return err("عدد الساعات لازم يكون رقم موجب");

  const res = await db.execute({
    sql: `INSERT INTO offclock_requests (employee_id, date, hours, reason) VALUES (?,?,?,?) RETURNING *`,
    args: [me.id, body.date, hours, body.reason || null],
  });
  await notifyAdmins(db, "new_request", "طلب إذن خروج من البصمة جديد", me.name + " طلب " + hours + " ساعة يوم " + body.date, "offclock_request", res.rows[0].id);
  return json({ request: res.rows[0] }, 201);
}

async function myOffclockRequests(db, me, monthStr) {
  const month = monthLikePattern(monthStr);
  const res = await db.execute({
    sql: "SELECT *, (SELECT COUNT(*) FROM request_attachments ra WHERE ra.request_type='offclock' AND ra.request_id=offclock_requests.id) as has_attachment FROM offclock_requests WHERE employee_id = ? AND date LIKE ? ORDER BY date DESC",
    args: [me.id, month],
  });
  return json({ requests: res.rows });
}

// ---------------------------------------------------------------- permission / early-leave (إذن انصراف)

const PERMISSION_MONTHLY_HOURS = 2;

async function requestPermission(db, me, body) {
  const missing = requireFields(body, ["date", "hours"]);
  if (missing) return err(`Missing field: ${missing}`);
  const hours = Number(body.hours);
  if (!(hours > 0)) return err("عدد الساعات لازم يكون رقم موجب");
  if (isWeekendStr(body.date)) return err("اليوم ده اجازة اسبوعية");

  const monthPrefix = body.date.slice(0, 7); // YYYY-MM
  const used = await db.execute({
    sql: `SELECT COALESCE(SUM(hours),0) as total FROM permission_requests
          WHERE employee_id = ? AND date LIKE ? AND status IN ('pending','approved')`,
    args: [me.id, monthPrefix + "%"],
  });
  const usedHours = Number(used.rows[0].total) || 0;
  if (usedHours + hours > PERMISSION_MONTHLY_HOURS) {
    return err(`رصيد إذن الانصراف الشهري (${PERMISSION_MONTHLY_HOURS} ساعة) مش كفاية — مستخدم/معلق بالفعل ${usedHours} ساعة`, 409);
  }

  const res = await db.execute({
    sql: `INSERT INTO permission_requests (employee_id, date, hours, reason) VALUES (?,?,?,?) RETURNING *`,
    args: [me.id, body.date, hours, body.reason || null],
  });
  await notifyAdmins(db, "new_request", "طلب إذن انصراف جديد", me.name + " طلب " + hours + " ساعة يوم " + body.date, "permission_request", res.rows[0].id);
  return json({ request: res.rows[0] }, 201);
}

async function myPermissionRequests(db, me, monthStr) {
  const month = monthLikePattern(monthStr);
  const res = await db.execute({
    sql: "SELECT *, (SELECT COUNT(*) FROM request_attachments ra WHERE ra.request_type='permission' AND ra.request_id=permission_requests.id) as has_attachment FROM permission_requests WHERE employee_id = ? AND date LIKE ? ORDER BY date DESC",
    args: [me.id, month],
  });
  return json({ requests: res.rows });
}

// ---------------------------------------------------------------- official holidays (read-only for employees)

// Every "month filter" list/report in the system accepts monthStr === "all"
// to mean "don't filter by month at all" — this builds the matching LIKE
// pattern (or a default of the current month when nothing valid was given).
function monthLikePattern(monthStr) {
  if (monthStr === "all") return "%";
  const month = (monthStr && /^\d{4}-\d{2}$/.test(monthStr)) ? monthStr : cairoDateStr().slice(0, 7);
  return month + "%";
}

async function officialHolidays(db, monthStr) {
  const res = await db.execute({
    sql: "SELECT * FROM official_holidays WHERE date LIKE ? ORDER BY date ASC",
    args: [monthLikePattern(monthStr)],
  });
  return json({ holidays: res.rows });
}

async function myPenalties(db, me, monthStr) {
  const month = monthLikePattern(monthStr);
  const res = await db.execute({
    sql: `SELECT p.*, a.name as deleted_by_name FROM penalties p
          LEFT JOIN employees a ON a.id = p.deleted_by
          WHERE p.employee_id = ? AND p.date LIKE ? ORDER BY p.date DESC`,
    args: [me.id, month],
  });
  return json({ penalties: res.rows });
}

async function myNotices(db, me, monthStr) {
  const month = monthLikePattern(monthStr);
  const res = await db.execute({
    sql: `SELECT n.*, a.name as deleted_by_name FROM notices n
          LEFT JOIN employees a ON a.id = n.deleted_by
          WHERE n.employee_id = ? AND n.date LIKE ? ORDER BY n.date DESC`,
    args: [me.id, month],
  });
  return json({ notices: res.rows });
}

async function myLateArrivals(db, me, monthStr) {
  const month = monthLikePattern(monthStr);
  const res = await db.execute({
    sql: "SELECT * FROM late_arrivals WHERE employee_id = ? AND date LIKE ? ORDER BY date DESC",
    args: [me.id, month],
  });
  return json({ late_arrivals: res.rows });
}

async function myBonuses(db, me, monthStr) {
  const month = monthLikePattern(monthStr);
  const res = await db.execute({
    sql: `SELECT b.*, a.name as deleted_by_name FROM bonuses b
          LEFT JOIN employees a ON a.id = b.deleted_by
          WHERE b.employee_id = ? AND b.date LIKE ? ORDER BY b.date DESC`,
    args: [me.id, month],
  });
  const rate = hourlyRate(me);
  const bonuses = res.rows.map((b) => ({ ...b, hours_equivalent: rate > 0 ? +(Number(b.amount_egp) / rate).toFixed(2) : 0 }));
  return json({ bonuses });
}

// ---------------------------------------------------------------- monthly report (core hours logic)

const LONG_SESSION_SECONDS = 12 * 3600; // flag any single attendance session or task segment over 12h

// Everything needed to build the "edit this day" admin UI: every raw
// attendance action, every task segment (with task/project context), which
// of those exceed 12 hours (and whether that's already been acknowledged),
// and the full edit history for the day.
// ================= Notifications: core helpers =================
// Every part of the app that wants to notify someone calls createNotification
// directly (or notifyAdmins to reach everyone with the admin role). This is
// the single insertion point — Part 4 (browser push) will hook in here too,
// so nothing else in the app needs to change when that's added.
async function createNotification(db, recipientId, type, title, body, relatedType, relatedId, audience) {
  if (!recipientId) return;
  await db.execute({
    sql: "INSERT INTO notifications (recipient_id, type, title, body, related_type, related_id, audience) VALUES (?,?,?,?,?,?,?)",
    args: [recipientId, type, title, body || null, relatedType || null, relatedId || null, audience || "personal"],
  });
}
async function notifyAdmins(db, type, title, body, relatedType, relatedId) {
  const admins = await db.execute({ sql: "SELECT id FROM employees WHERE role = 'admin' AND is_active = 1", args: [] });
  for (const a of admins.rows) {
    await createNotification(db, a.id, type, title, body, relatedType, relatedId, "admin");
  }
}

// Runs whenever someone opens the app — evaluated fresh each time rather
// than on a schedule (no Cloudflare Cron Trigger needed). Each specific
// notification instance is deduped via notification_time_checks so the
// same deadline or session doesn't re-notify on every single visit.
const DEADLINE_APPROACHING_HOURS = 24;
async function markIfNew(db, checkKey) {
  try {
    await db.execute({ sql: "INSERT INTO notification_time_checks (check_key) VALUES (?)", args: [checkKey] });
    return true; // first time seeing this — go ahead and notify
  } catch (e) {
    return false; // UNIQUE constraint hit — already notified before, skip
  }
}

async function runDeadlineChecks(db, employeeId) {
  const nowMs = Date.now();
  const res = await db.execute({
    sql: "SELECT id, name, employee_id, deadline_at FROM tasks WHERE employee_id = ? AND deadline_at IS NOT NULL AND end_time IS NULL AND deleted_at IS NULL",
    args: [employeeId],
  });
  for (const t of res.rows) {
    const deadlineMs = new Date(t.deadline_at + "Z").getTime();
    const hoursLeft = (deadlineMs - nowMs) / 3600000;
    if (hoursLeft < 0) {
      if (await markIfNew(db, "deadline_overdue||task:" + t.id)) {
        await createNotification(db, employeeId, "deadline_overdue", "معاد تسليم فات", "تاسك \"" + t.name + "\" فات معاد تسليمه", "task", t.id);
      }
    } else if (hoursLeft <= DEADLINE_APPROACHING_HOURS) {
      if (await markIfNew(db, "deadline_approaching||task:" + t.id)) {
        await createNotification(db, employeeId, "deadline_approaching", "معاد تسليم قرّب", "تاسك \"" + t.name + "\" باقي عليه أقل من يوم", "task", t.id);
      }
    }
  }
}

async function runAdminWideChecks(db) {
  const nowMs = Date.now();
  const [taskRes, attRes, adminsRes] = await Promise.all([
    db.execute({
      sql: `SELECT t.id, t.name, t.employee_id, t.deadline_at, e.name as emp_name FROM tasks t
            JOIN employees e ON e.id = t.employee_id
            WHERE t.deadline_at IS NOT NULL AND t.end_time IS NULL AND t.deleted_at IS NULL`,
      args: [],
    }),
    db.execute({
      sql: `SELECT a.*, e.name as emp_name FROM attendance a JOIN employees e ON e.id = a.employee_id
            WHERE a.date >= ? ORDER BY a.employee_id ASC, a.created_at ASC`,
      args: [addDaysToDateStr(cairoDateStr(), -14)],
    }),
    db.execute({ sql: "SELECT id FROM employees WHERE role = 'admin' AND is_active = 1", args: [] }),
  ]);
  const adminIds = adminsRes.rows.map((a) => a.id);
  if (!adminIds.length) return;

  // Gather every candidate notification in memory first (zero queries so
  // far beyond the 3 above) — deadline checks, then long-session/unpaired
  // sign-in checks, exactly the same detection logic as before.
  const candidates = [];
  for (const t of taskRes.rows) {
    const hoursLeft = (new Date(t.deadline_at + "Z").getTime() - nowMs) / 3600000;
    if (hoursLeft < 0) {
      candidates.push({ checkKey: "admin_deadline_overdue||task:" + t.id, type: "deadline_overdue", title: "معاد تسليم فات", body: t.emp_name + " — تاسك \"" + t.name + "\" فات معاده", relatedType: "task", relatedId: t.id });
    } else if (hoursLeft <= DEADLINE_APPROACHING_HOURS) {
      candidates.push({ checkKey: "admin_deadline_approaching||task:" + t.id, type: "deadline_approaching", title: "معاد تسليم قرّب", body: t.emp_name + " — تاسك \"" + t.name + "\" باقي عليه أقل من يوم", relatedType: "task", relatedId: t.id });
    }
  }
  const byEmployee = {};
  for (const r of attRes.rows) { (byEmployee[r.employee_id] = byEmployee[r.employee_id] || []).push(r); }
  for (const empId in byEmployee) {
    let pendingIn = null;
    for (const r of byEmployee[empId]) {
      if (r.action === "sign_in") {
        if (pendingIn) {
          candidates.push({ checkKey: "admin_unpaired_sign_in||attendance:" + pendingIn.id, type: "unpaired_sign_in", title: "تسجيل دخول من غير خروج مرتبط", body: r.emp_name + " — يوم " + pendingIn.date, relatedType: "attendance", relatedId: pendingIn.id });
        }
        pendingIn = r;
      } else if (r.action === "sign_out" && pendingIn) {
        const secs = Math.floor((new Date(r.created_at + "Z").getTime() - new Date(pendingIn.created_at + "Z").getTime()) / 1000);
        if (secs > LONG_SESSION_SECONDS) {
          candidates.push({ checkKey: "admin_long_attendance||attendance:" + pendingIn.id, type: "long_session", title: "جلسة حضور طويلة", body: r.emp_name + " — يوم " + pendingIn.date + " (" + (secs / 3600).toFixed(1) + " ساعة)", relatedType: "attendance", relatedId: pendingIn.id });
        }
        pendingIn = null;
      }
    }
  }
  if (!candidates.length) return;

  // ONE query to see which of these were already notified before (instead
  // of one INSERT-and-catch-duplicate attempt per candidate).
  const placeholders = candidates.map(() => "?").join(",");
  const existingRes = await db.execute({
    sql: `SELECT check_key FROM notification_time_checks WHERE check_key IN (${placeholders})`,
    args: candidates.map((c) => c.checkKey),
  });
  const existingKeys = new Set(existingRes.rows.map((r) => r.check_key));
  const newOnes = candidates.filter((c) => !existingKeys.has(c.checkKey));
  if (!newOnes.length) return;

  // ONE batched insert for the check markers, and ONE batched insert for
  // every (candidate × admin) notification row — total stays at 2 queries
  // here no matter how many candidates or admins there are.
  const checkValuesSql = newOnes.map(() => "(?)").join(",");
  await db.execute({ sql: `INSERT INTO notification_time_checks (check_key) VALUES ${checkValuesSql}`, args: newOnes.map((c) => c.checkKey) });

  const notifRows = [];
  for (const c of newOnes) {
    for (const adminId of adminIds) {
      notifRows.push([adminId, c.type, c.title, c.body, c.relatedType, c.relatedId, "admin"]);
    }
  }
  const notifValuesSql = notifRows.map(() => "(?,?,?,?,?,?,?)").join(",");
  await db.execute({
    sql: `INSERT INTO notifications (recipient_id, type, title, body, related_type, related_id, audience) VALUES ${notifValuesSql}`,
    args: notifRows.flat(),
  });
}

async function dayDetail(db, employeeId, date) {
  const prevDay = addDaysToDateStr(date, -1);
  const nextDay = addDaysToDateStr(date, 1);
  const [attRes, segRes, logRes, ackRes] = await Promise.all([
    db.execute({ sql: "SELECT * FROM attendance WHERE employee_id = ? AND date BETWEEN ? AND ? ORDER BY created_at ASC", args: [employeeId, prevDay, nextDay] }),
    db.execute({
      sql: `SELECT ts.*, t.name as task_name, t.project as project_display, t.project_id, t.deleted_at as task_deleted_at, p.code as p_code, p.name as p_name
            FROM task_segments ts JOIN tasks t ON t.id = ts.task_id LEFT JOIN projects p ON p.id = t.project_id
            WHERE ts.employee_id = ? AND ts.date BETWEEN ? AND ? ORDER BY ts.created_at ASC`,
      args: [employeeId, prevDay, nextDay],
    }),
    db.execute({ sql: "SELECT l.*, e.name as edited_by_name FROM day_edit_log l LEFT JOIN employees e ON e.id = l.edited_by WHERE l.employee_id = ? AND l.date = ? ORDER BY l.edited_at DESC", args: [employeeId, date] }),
    db.execute({ sql: "SELECT * FROM anomaly_acknowledgment WHERE employee_id = ?", args: [employeeId] }),
  ]);

  const ackSet = new Set(ackRes.rows.map((a) => a.anomaly_type + "||" + a.record_id));
  const anomalies = [];

  // Pair sign_in/sign_out across the WHOLE 3-day window (a session starting
  // late on `date` can legitimately close after midnight, dated the next
  // day) — then keep only pairs actually relevant to `date`: the sign-in
  // happened on `date`, or the sign-out closing a still-open earlier
  // session happened on `date`.
  const relevantAttendanceIds = new Set();
  let pendingIn = null;
  for (const r of attRes.rows) {
    if (r.action === "sign_in") {
      if (pendingIn) {
        // Orphaned sign-in (never closed before this new one) — make it
        // visible in the edit list (so it can be fixed or deleted) and
        // flag it, instead of letting it silently vanish from the totals.
        if (pendingIn.date === date) {
          relevantAttendanceIds.add(pendingIn.id);
          anomalies.push({
            type: "unpaired_sign_in", record_id: pendingIn.id,
            acknowledged: ackSet.has("unpaired_sign_in||" + pendingIn.id),
            detail_from: `${pendingIn.time} (${pendingIn.date})`, detail_to: null,
          });
        }
      }
      pendingIn = r;
    } else if (r.action === "sign_out" && pendingIn) {
      if (pendingIn.date === date || r.date === date) {
        relevantAttendanceIds.add(pendingIn.id);
        relevantAttendanceIds.add(r.id);
      }
      const secs = Math.floor((new Date(r.created_at + "Z").getTime() - new Date(pendingIn.created_at + "Z").getTime()) / 1000);
      if (secs > LONG_SESSION_SECONDS && (pendingIn.date === date || r.date === date)) {
        anomalies.push({
          type: "long_attendance", record_id: pendingIn.id, seconds: secs,
          acknowledged: ackSet.has("long_attendance||" + pendingIn.id),
          detail_from: `${pendingIn.time} (${pendingIn.date})`, detail_to: `${r.time} (${r.date})`,
        });
      }
      pendingIn = null;
    }
  }
  // An unclosed sign-in that belongs to `date` (still open) is relevant too.
  if (pendingIn && pendingIn.date === date) relevantAttendanceIds.add(pendingIn.id);
  const relevantAttendance = attRes.rows.filter((r) => relevantAttendanceIds.has(r.id));

  const relevantSegments = segRes.rows.filter((s) => {
    const startDate = s.date;
    const endDate = s.ended_at ? s.ended_at.slice(0, 10) : null;
    return startDate === date || endDate === date;
  });
  for (const s of relevantSegments) {
    if (!s.ended_at) continue;
    const secs = Math.floor((new Date(s.ended_at + "Z").getTime() - new Date(s.created_at + "Z").getTime()) / 1000);
    if (secs > LONG_SESSION_SECONDS) {
      anomalies.push({
        type: "long_task_segment", record_id: s.id, seconds: secs,
        acknowledged: ackSet.has("long_task_segment||" + s.id),
        task_name: s.task_name,
        detail_from: `${s.start_display} (${s.date})`, detail_to: `${s.end_display} (${s.ended_at.slice(0,10)})`,
      });
    }
  }

  return json({
    date, attendance: relevantAttendance, segments: relevantSegments,
    edit_log: logRes.rows, anomalies,
  });
}

// Shared by both branches in applyDayEdits below — was duplicated
// identically in each: validates the date format and hour range, then
// computes the UTC storage value and Cairo-local display string for it.
function validateDayEditTime(targetDate, hour, minute) {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(targetDate)) return { ok: false, error: "تاريخ غير صحيح" };
  if (!(Number(hour) >= 0 && Number(hour) <= 23)) return { ok: false, error: "ساعة غير صحيحة" };
  const newUtc = cairoLocalToUtcStringPrecise(targetDate, hour, minute || 0);
  const displayTime = new Date(newUtc + "Z").toLocaleString("en-US", { timeZone: TZ, hour: "numeric", minute: "2-digit", hour12: true });
  return { ok: true, newUtc, displayTime };
}

async function applyDayEdits(db, admin, employeeId, date, edits, note) {
  if (!Array.isArray(edits) || !edits.length) return err("مفيش تعديلات");
  const empRow = await db.execute({ sql: "SELECT name FROM employees WHERE id = ?", args: [employeeId] });
  const empFirstName = (empRow.rows[0] ? empRow.rows[0].name : "").split(" ")[0];

  // Every change is queued here instead of being INSERTed one at a time —
  // Cloudflare Workers caps how many database calls a single request can
  // make, and a batch touching several fields would otherwise burn one
  // extra call per field just for the audit log. All of them go in with
  // ONE multi-row INSERT at the very end.
  const logQueue = [];
  const queueLog = (editType, recordId, fieldName, oldValue, newValue) => {
    logQueue.push([employeeId, date, editType, recordId, fieldName, oldValue, newValue, note || null, admin.id]);
  };
  // task_segment edits recompute their task's total duration from ALL its
  // segments — if a batch touches several segments of the same task, doing
  // that recompute after every single one is wasted work (only the FINAL
  // state matters). Deferred to run once per unique task after the loop.
  const touchedTaskIds = new Set();

  for (const ed of edits) {
    const action = ed.action || "edit";

    if (ed.type === "task" && (action === "delete" || action === "restore")) {
      const cur = await db.execute({ sql: "SELECT * FROM tasks WHERE id = ? AND employee_id = ?", args: [ed.record_id, employeeId] });
      const row = cur.rows[0];
      if (!row) return err("تاسك غير موجود");
      if (action === "delete") {
        await db.execute({ sql: "UPDATE tasks SET deleted_at = datetime('now'), deleted_by = ? WHERE id = ?", args: [admin.id, ed.record_id] });
      } else {
        await db.execute({ sql: "UPDATE tasks SET deleted_at = NULL, deleted_by = NULL WHERE id = ?", args: [ed.record_id] });
      }
      queueLog("task", ed.record_id, action === "delete" ? "delete_task" : "restore_task", row.name, action === "delete" ? null : row.name);
      continue;
    }

    if (ed.type === "attendance" && action === "delete") {
      const cur = await db.execute({ sql: "SELECT * FROM attendance WHERE id = ? AND employee_id = ?", args: [ed.record_id, employeeId] });
      const row = cur.rows[0];
      if (!row) return err("سجل حضور غير موجود");
      await db.execute({ sql: "DELETE FROM attendance WHERE id = ?", args: [ed.record_id] });
      queueLog("attendance", ed.record_id, "delete_" + row.action, row.created_at, null);
      continue;
    }

    if (ed.type === "attendance") {
      const targetDate = ed.date || date;
      const tv = validateDayEditTime(targetDate, ed.hour, ed.minute);
      if (!tv.ok) return err(tv.error);
      const { newUtc, displayTime } = tv;

      if (action === "add") {
        const actionType = ed.attendance_action === "sign_out" ? "sign_out" : "sign_in";
        const res = await db.execute({
          sql: "INSERT INTO attendance (employee_id, date, action, time, first_name, created_at) VALUES (?,?,?,?,?,?) RETURNING *",
          args: [employeeId, targetDate, actionType, displayTime, empFirstName, newUtc],
        });
        queueLog("attendance", res.rows[0].id, "add_" + actionType, null, newUtc);
      } else {
        const cur = await db.execute({ sql: "SELECT * FROM attendance WHERE id = ? AND employee_id = ?", args: [ed.record_id, employeeId] });
        const row = cur.rows[0];
        if (!row) return err("سجل حضور غير موجود");
        await db.execute({ sql: "UPDATE attendance SET date = ?, created_at = ?, time = ? WHERE id = ?", args: [targetDate, newUtc, displayTime, ed.record_id] });
        queueLog("attendance", ed.record_id, row.action, row.created_at, newUtc);
      }
    } else if (ed.type === "task_segment") {
      const targetDate = ed.date || date;
      const tv2 = validateDayEditTime(targetDate, ed.hour, ed.minute);
      if (!tv2.ok) return err(tv2.error);
      const { newUtc, displayTime } = tv2;

      const cur = await db.execute({ sql: "SELECT * FROM task_segments WHERE id = ? AND employee_id = ?", args: [ed.record_id, employeeId] });
      const row = cur.rows[0];
      if (!row) return err("جزء شغل غير موجود");
      const field = ed.field === "end" ? "ended_at" : "created_at";
      const displayField = ed.field === "end" ? "end_display" : "start_display";
      let sql = `UPDATE task_segments SET ${field} = ?, ${displayField} = ?`;
      const args = [newUtc, displayTime];
      if (ed.field !== "end") { sql += ", date = ?"; args.push(targetDate); } // segment's own "date" tracks its START day
      sql += " WHERE id = ?";
      args.push(ed.record_id);
      await db.execute({ sql, args });
      queueLog("task_segment", ed.record_id, ed.field === "end" ? "segment_end" : "segment_start", row[field], newUtc);
      touchedTaskIds.add(row.task_id);
    } else if (ed.type === "new_task") {
      const missing = requireFields(ed, ["project_id", "name", "start_date", "start_hour", "end_date", "end_hour"]);
      if (missing) return err(`Missing field for new task: ${missing}`);
      const projRes = await db.execute({ sql: "SELECT * FROM projects WHERE id = ?", args: [ed.project_id] });
      const proj = projRes.rows[0];
      if (!proj) return err("مشروع غير موجود");
      const startUtc = cairoLocalToUtcStringPrecise(ed.start_date, ed.start_hour, ed.start_minute || 0);
      const endUtc = cairoLocalToUtcStringPrecise(ed.end_date, ed.end_hour, ed.end_minute || 0);
      if (new Date(endUtc + "Z").getTime() <= new Date(startUtc + "Z").getTime()) return err("معاد النهاية لازم يكون بعد البداية");
      const startDisplay = new Date(startUtc + "Z").toLocaleString("en-US", { timeZone: TZ, hour: "numeric", minute: "2-digit", hour12: true });
      const endDisplay = new Date(endUtc + "Z").toLocaleString("en-US", { timeZone: TZ, hour: "numeric", minute: "2-digit", hour12: true });
      const durationSecs = Math.floor((new Date(endUtc + "Z").getTime() - new Date(startUtc + "Z").getTime()) / 1000);
      const displayName = taskProjectDisplay(proj);
      const taskRes = await db.execute({
        sql: `INSERT INTO tasks (employee_id, project, project_id, name, description, date, time, start_time, end_time, duration, first_name)
              VALUES (?,?,?,?,?,?,?,?,?,?,?) RETURNING *`,
        args: [employeeId, displayName, proj.id, ed.name, ed.description || "", ed.start_date, startDisplay, startDisplay, endDisplay, durationSecs, empFirstName],
      });
      await db.execute({
        sql: "INSERT INTO task_segments (task_id, employee_id, date, start_display, created_at, end_display, ended_at) VALUES (?,?,?,?,?,?,?)",
        args: [taskRes.rows[0].id, employeeId, ed.start_date, startDisplay, startUtc, endDisplay, endUtc],
      });
      queueLog("task_segment", taskRes.rows[0].id, "add_task", null, ed.name + " (" + startDisplay + " → " + endDisplay + ")");

      // "Actual hours worked" and overtime are computed from ATTENDANCE
      // (sign-in/out), not from the task itself — extend whatever
      // attendance already exists for the day so it covers the new
      // task's full span (or add it if there's none at all).
      const taskStartMs = new Date(startUtc + "Z").getTime();
      const taskEndMs = new Date(endUtc + "Z").getTime();
      const attForDay = await db.execute({ sql: "SELECT * FROM attendance WHERE employee_id = ? AND date = ? ORDER BY created_at ASC", args: [employeeId, ed.start_date] });
      let earliestIn = null, latestOut = null;
      for (const r of attForDay.rows) {
        if (r.action === "sign_in" && (!earliestIn || new Date(r.created_at + "Z").getTime() < new Date(earliestIn.created_at + "Z").getTime())) earliestIn = r;
        if (r.action === "sign_out" && (!latestOut || new Date(r.created_at + "Z").getTime() > new Date(latestOut.created_at + "Z").getTime())) latestOut = r;
      }

      if (!earliestIn) {
        await db.execute({ sql: "INSERT INTO attendance (employee_id, date, action, time, first_name, created_at) VALUES (?,?,?,?,?,?)", args: [employeeId, ed.start_date, "sign_in", startDisplay, empFirstName, startUtc] });
        queueLog("attendance", taskRes.rows[0].id, "add_sign_in", null, startUtc);
      } else if (new Date(earliestIn.created_at + "Z").getTime() > taskStartMs) {
        await db.execute({ sql: "UPDATE attendance SET created_at = ?, time = ? WHERE id = ?", args: [startUtc, startDisplay, earliestIn.id] });
        queueLog("attendance", earliestIn.id, "sign_in", earliestIn.created_at, startUtc);
      }

      if (!latestOut) {
        await db.execute({ sql: "INSERT INTO attendance (employee_id, date, action, time, first_name, created_at) VALUES (?,?,?,?,?,?)", args: [employeeId, ed.end_date, "sign_out", endDisplay, empFirstName, endUtc] });
        queueLog("attendance", taskRes.rows[0].id, "add_sign_out", null, endUtc);
      } else if (new Date(latestOut.created_at + "Z").getTime() < taskEndMs) {
        await db.execute({ sql: "UPDATE attendance SET created_at = ?, time = ?, date = ? WHERE id = ?", args: [endUtc, endDisplay, ed.end_date, latestOut.id] });
        queueLog("attendance", latestOut.id, "sign_out", latestOut.created_at, endUtc);
      }
    } else {
      return err("نوع تعديل غير معروف");
    }
  }

  for (const taskId of touchedTaskIds) {
    const segs = await db.execute({ sql: "SELECT * FROM task_segments WHERE task_id = ?", args: [taskId] });
    let total = 0;
    for (const s of segs.rows) { if (s.ended_at) total += Math.max(0, Math.floor((new Date(s.ended_at + "Z").getTime() - new Date(s.created_at + "Z").getTime()) / 1000)); }
    await db.execute({ sql: "UPDATE tasks SET duration = ? WHERE id = ?", args: [total, taskId] });
  }

  if (logQueue.length) {
    const valuesSql = logQueue.map(() => "(?,?,?,?,?,?,?,?,?)").join(",");
    await db.execute({
      sql: `INSERT INTO day_edit_log (employee_id, date, edit_type, record_id, field_name, old_value, new_value, note, edited_by) VALUES ${valuesSql}`,
      args: logQueue.flat(),
    });
  }
  return json({ ok: true });
}

async function monthlyReport(db, employeeId, monthStr) {
  const isAllMonths = monthStr === "all";
  const now = new Date();
  let year, month;
  if (!isAllMonths) {
    if (monthStr && /^\d{4}-\d{2}$/.test(monthStr)) {
      [year, month] = monthStr.split("-").map(Number);
    } else {
      const p = cairoParts(now);
      year = Number(p.y); month = Number(p.m);
    }
  }

  const empRes = await db.execute({ sql: "SELECT * FROM employees WHERE id = ?", args: [employeeId] });
  const emp = empRes.rows[0];
  if (!emp) return err("Employee not found", 404);

  const dayHours = Number(emp.daily_work_hours) || 8;
  const daySeconds = dayHours * 3600;

  let firstDay, lastDay, monthPrefix;
  if (isAllMonths) {
    // Full history: from the day the employee was registered through today.
    firstDay = (emp.created_at || cairoDateStr()).slice(0, 10);
    lastDay = cairoDateStr();
    monthPrefix = null; // no single-month prefix makes sense in "all" mode
  } else {
    firstDay = `${year}-${String(month).padStart(2, "0")}-01`;
    const lastDayNum = daysInMonth(year, month);
    lastDay = `${year}-${String(month).padStart(2, "0")}-${String(lastDayNum).padStart(2, "0")}`;
    monthPrefix = `${year}-${String(month).padStart(2, "0")}`;
  }

  const [attRows, leaveRows, otRows, holidayRows, finRows, offRows, permRows, penaltyRows, projectRows, breakRows, bonusRows, lateRows, deadlineTaskRows, dayTaskRows, holidayWorkRows, otPolicyRows] = await Promise.all([
    db.execute({
      sql: "SELECT * FROM attendance WHERE employee_id = ? AND date BETWEEN ? AND ? ORDER BY created_at ASC",
      args: [employeeId, firstDay, addDaysToDateStr(lastDay, 1)],
    }),
    db.execute({
      sql: "SELECT * FROM leave_requests WHERE employee_id = ? AND COALESCE(end_date, date) >= ? AND date <= ? AND status = 'approved'",
      args: [employeeId, firstDay, lastDay],
    }),
    db.execute({
      sql: `SELECT DISTINCT ts.date FROM task_segments ts
            JOIN tasks t ON t.id = ts.task_id
            JOIN projects p ON p.id = t.project_id
            WHERE t.employee_id = ? AND ts.date BETWEEN ? AND ? AND p.overtime_enabled = 1 AND t.deleted_at IS NULL`,
      args: [employeeId, firstDay, lastDay],
    }),
    db.execute({
      sql: "SELECT * FROM official_holidays WHERE date BETWEEN ? AND ?",
      args: [firstDay, lastDay],
    }),
    db.execute({
      sql: "SELECT * FROM financial_requests WHERE employee_id = ? AND status = 'approved' AND requested_at LIKE ?",
      args: [employeeId, isAllMonths ? "%" : monthPrefix + "%"],
    }),
    db.execute({
      sql: "SELECT * FROM offclock_requests WHERE employee_id = ? AND date BETWEEN ? AND ? AND status = 'approved'",
      args: [employeeId, firstDay, lastDay],
    }),
    db.execute({
      sql: "SELECT * FROM permission_requests WHERE employee_id = ? AND date BETWEEN ? AND ? AND status = 'approved'",
      args: [employeeId, firstDay, lastDay],
    }),
    db.execute({
      sql: "SELECT * FROM penalties WHERE employee_id = ? AND date BETWEEN ? AND ? AND deleted_at IS NULL",
      args: [employeeId, firstDay, lastDay],
    }),
    db.execute({
      sql: `SELECT p.code, p.name, p.category, p.type, p.sub_code, p.simple_label,
                   SUM(COALESCE(t.duration,0)) as total_seconds, COUNT(*) as task_count
            FROM tasks t JOIN projects p ON p.id = t.project_id
            WHERE t.employee_id = ? AND t.date BETWEEN ? AND ? AND t.deleted_at IS NULL
            GROUP BY p.code, p.name, p.category, p.type, p.sub_code ORDER BY total_seconds DESC`,
      args: [employeeId, firstDay, lastDay],
    }),
    db.execute({
      sql: "SELECT * FROM breaks WHERE employee_id = ? AND date BETWEEN ? AND ?",
      args: [employeeId, firstDay, lastDay],
    }),
    db.execute({
      sql: "SELECT * FROM bonuses WHERE employee_id = ? AND date BETWEEN ? AND ? AND deleted_at IS NULL",
      args: [employeeId, firstDay, lastDay],
    }),
    db.execute({
      sql: "SELECT * FROM late_arrivals WHERE employee_id = ? AND date BETWEEN ? AND ?",
      args: [employeeId, firstDay, lastDay],
    }),
    db.execute({
      sql: "SELECT * FROM tasks WHERE employee_id = ? AND date BETWEEN ? AND ? AND deadline_at IS NOT NULL AND end_time IS NOT NULL AND deleted_at IS NULL",
      args: [employeeId, firstDay, lastDay],
    }),
    db.execute({
      sql: `SELECT DISTINCT t.*, p.code as p_code, p.name as p_name, p.category, p.type, p.sub_code, p.simple_label,
                   ts.date as segment_date
            FROM tasks t
            JOIN task_segments ts ON ts.task_id = t.id
            LEFT JOIN projects p ON p.id = t.project_id
            WHERE t.employee_id = ? AND ts.date BETWEEN ? AND ? AND t.deleted_at IS NULL`,
      args: [employeeId, firstDay, lastDay],
    }),
    // Admin decisions on weekly-off / holiday work days (Nov 2026 onward).
    // If the table isn't there yet the report degrades to "no decisions"
    // instead of failing.
    db.execute({
      sql: "SELECT * FROM holiday_work_requests WHERE employee_id = ? AND date BETWEEN ? AND ?",
      args: [employeeId, firstDay, lastDay],
    }).catch(() => ({ rows: [] })),
    // Auto Overtime switch history (schema_v30). Missing table => switch is off.
    db.execute({
      sql: "SELECT enabled, effective_from FROM employee_overtime_policy WHERE employee_id = ? ORDER BY effective_from ASC, id ASC",
      args: [employeeId],
    }).catch(() => ({ rows: [] })),
  ]);

  const holidayWorkByDate = {};
  for (const r of holidayWorkRows.rows) holidayWorkByDate[r.date] = r;

  // Multiplier for a day worked on a weekly-off day / official holiday.
  // Legacy dates (before the cut-off) are always x2. From the cut-off on it
  // is x1 unless the admin decided "double"; an undecided (pending) day is
  // counted x1 for now and is flagged so it is obvious a decision is due.
  const holidayWorkInfo = (dateStr) => {
    if (dateStr < HOLIDAY_RULE_START) return { multiplier: 2, decision_status: "legacy", decision: null };
    const hw = holidayWorkByDate[dateStr];
    if (!hw) return { multiplier: 1, decision_status: "none", decision: null };
    if (hw.status === "decided" && hw.decision === "double") return { multiplier: 2, decision_status: "decided", decision: "double" };
    if (hw.status === "decided") return { multiplier: 1, decision_status: "decided", decision: "normal" };
    return { multiplier: 1, decision_status: "pending", decision: null };
  };

  const leaveByDate = {};
  for (const r of leaveRows.rows) {
    const rangeEnd = r.end_date || r.date;
    let cur = r.date > firstDay ? r.date : firstDay;
    const stop = rangeEnd < lastDay ? rangeEnd : lastDay;
    let guard = 0;
    while (cur <= stop && guard < 400) {
      leaveByDate[cur] = r;
      cur = addDaysToDateStr(cur, 1);
      guard++;
    }
  }
  const otDates = new Set(otRows.rows.map((r) => r.date));
  // Auto Overtime: the latest switch change on or before the day decides.
  const autoOvertimeOn = (dateStr) => {
    let on = false;
    for (const r of otPolicyRows.rows) {
      if (String(r.effective_from) <= dateStr) on = Number(r.enabled) === 1; else break;
    }
    return on;
  };
  const holidayByDate = {};
  for (const r of holidayRows.rows) holidayByDate[r.date] = r;
  const breakSecondsByDate = {};
  for (const b of breakRows.rows) {
    if (b.duration) breakSecondsByDate[b.date] = (breakSecondsByDate[b.date] || 0) + Number(b.duration);
  }

  const todayStr = cairoDateStr();
  const days = [];
  let totalCountedSeconds = 0;
  let totalActualSeconds = 0;
  let totalOvertimeSeconds = 0;
  let totalAutoOvertimeSeconds = 0;  // counted overtime that exists only because Auto Overtime is on
  let totalHolidayBonusSeconds = 0;  // actual hours worked on holidays that are counted x2 (legacy auto, or admin "double")
  let totalHolidayOffSeconds = 0;    // auto-granted 8h on unworked holidays
  let totalWeekendBonusSeconds = 0;  // actual hours worked on weekly-off days that are counted x2 (legacy auto, or admin "double")
  let totalHolidayNormalSeconds = 0; // actual hours worked on holidays counted x1 (Nov 2026 onward)
  let totalWeekendNormalSeconds = 0; // actual hours worked on weekly-off days counted x1 (Nov 2026 onward)
  let holidayWorkPendingCount = 0;   // worked weekly-off/holiday days still awaiting the admin's decision
  let requiredSeconds = 0;           // baseline hours the employee was expected to work this month so far
  let totalUncountedOvertimeSeconds = 0; // worked past required, but no overtime-enabled project that day
  let totalRegularWorkSeconds = 0;   // capped (<=8h/day) portion of ordinary worked days
  let totalLeaveCreditSeconds = 0;   // auto 8h/day credit for approved leave
  let absentDays = 0;
  let leaveDaysCasual = 0;
  let leaveDaysAnnual = 0;
  let leaveDaysSick = 0;

  // Pair sign_in/sign_out chronologically across the WHOLE fetched range (not
  // grouped by calendar date) so a shift that crosses midnight still counts
  // as one session, attributed to the date the employee SIGNED IN — not the
  // date they happened to sign out.
  const sessionsByDate = {};   // sign-in date -> total actual seconds worked that day
  const daysWithSignIn = new Set();
  const timesByDate = {};      // sign-in date -> { in_time, out_time } (first sign-in / last sign-out shown that day)
  {
    let pendingIn = null;
    for (const e of attRows.rows) {
      if (e.action === "sign_in") {
        pendingIn = e;
        daysWithSignIn.add(e.date);
        if (!timesByDate[e.date]) timesByDate[e.date] = {};
        if (!timesByDate[e.date].in_time) timesByDate[e.date].in_time = e.time;
      } else if (e.action === "sign_out" && pendingIn) {
        const inMs = new Date(pendingIn.created_at + "Z").getTime();
        const outMs = new Date(e.created_at + "Z").getTime();
        if (outMs > inMs) {
          const secs = Math.floor((outMs - inMs) / 1000);
          sessionsByDate[pendingIn.date] = (sessionsByDate[pendingIn.date] || 0) + secs;
        }
        if (!timesByDate[pendingIn.date]) timesByDate[pendingIn.date] = {};
        timesByDate[pendingIn.date].out_time = e.time;
        pendingIn = null;
      }
    }
  }

  // "Required hours" is a pure calendar figure for the WHOLE month — total
  // days minus weekly-off days minus official holidays — known in advance
  // and completely independent of attendance/leave/absence, so it doesn't
  // wait for the month (or even today) to happen, and it updates instantly
  // whenever an official holiday is added/removed.
  for (let dateStr = firstDay; dateStr <= lastDay; dateStr = addDaysToDateStr(dateStr, 1)) {
    if (isWeekendStr(dateStr)) continue;
    if (holidayByDate[dateStr]) continue;
    requiredSeconds += daySeconds;
  }

  for (let dateStr = firstDay; dateStr <= lastDay; dateStr = addDaysToDateStr(dateStr, 1)) {
    if (dateStr > todayStr) break; // don't project future days

    const breakSecs = breakSecondsByDate[dateStr] || 0;
    const times = timesByDate[dateStr] || {};

    if (isWeekendStr(dateStr)) {
      // Weekly off day — completely neutral: not required, and not counted
      // either unless the employee actually worked it (then doubled).
      const actualSeconds = sessionsByDate[dateStr] || 0;
      if (actualSeconds > 0) {
        const hwi = holidayWorkInfo(dateStr);
        const countedSeconds = actualSeconds * hwi.multiplier;
        totalActualSeconds += actualSeconds;
        totalCountedSeconds += countedSeconds;
        if (hwi.multiplier === 2) totalWeekendBonusSeconds += actualSeconds; else totalWeekendNormalSeconds += actualSeconds;
        if (hwi.decision_status === "pending" || hwi.decision_status === "none") holidayWorkPendingCount++;
        days.push({ date: dateStr, status: "weekend_worked", actual_seconds: actualSeconds, counted_seconds: countedSeconds,
          multiplier: hwi.multiplier, decision_status: hwi.decision_status, decision: hwi.decision,
          sign_in_time: times.in_time || null, sign_out_time: times.out_time || null, break_seconds: breakSecs });
      } else {
        days.push({ date: dateStr, status: "weekend", counted_seconds: 0, break_seconds: breakSecs });
      }
      continue;
    }

    const holiday = holidayByDate[dateStr];
    if (holiday) {
      // Official holiday — same neutral treatment as a weekly off day: not
      // required, not counted unless actually worked (then doubled).
      const actualSeconds = sessionsByDate[dateStr] || 0;
      if (actualSeconds > 0) {
        const hwi = holidayWorkInfo(dateStr);
        const countedSeconds = actualSeconds * hwi.multiplier;
        totalActualSeconds += actualSeconds;
        totalCountedSeconds += countedSeconds;
        if (hwi.multiplier === 2) totalHolidayBonusSeconds += actualSeconds; else totalHolidayNormalSeconds += actualSeconds;
        if (hwi.decision_status === "pending" || hwi.decision_status === "none") holidayWorkPendingCount++;
        days.push({
          date: dateStr, status: "official_holiday_worked", holiday_label: holiday.label,
          actual_seconds: actualSeconds, counted_seconds: countedSeconds,
          multiplier: hwi.multiplier, decision_status: hwi.decision_status, decision: hwi.decision,
          sign_in_time: times.in_time || null, sign_out_time: times.out_time || null, break_seconds: breakSecs,
        });
      } else {
        days.push({ date: dateStr, status: "official_holiday_off", holiday_label: holiday.label, counted_seconds: 0, break_seconds: breakSecs });
      }
      continue;
    }

    const leave = leaveByDate[dateStr];
    if (leave) {
      // Approved leave — required already includes this day via the
      // calendar-only pre-pass above; the employee just gets full credit
      // on the counted side, so the net effect for this day is zero.
      totalCountedSeconds += daySeconds;
      totalLeaveCreditSeconds += daySeconds;
      if (leave.type === "casual") leaveDaysCasual++; else if (leave.type === "sick") leaveDaysSick++; else leaveDaysAnnual++;
      days.push({ date: dateStr, status: "leave", leave_type: leave.type, counted_seconds: daySeconds, break_seconds: breakSecs });
      continue;
    }

    // A regular required work day (already counted in the pre-pass above).

    if (!daysWithSignIn.has(dateStr)) {
      if (dateStr < todayStr) absentDays++;
      days.push({ date: dateStr, status: dateStr < todayStr ? "absent" : "today_pending", actual_seconds: 0, counted_seconds: 0, break_seconds: breakSecs });
      continue;
    }

    const actualSeconds = sessionsByDate[dateStr] || 0;
    const overtimeByProject = otDates.has(dateStr);
    const overtimeByAuto = autoOvertimeOn(dateStr);
    const overtimeApproved = overtimeByProject || overtimeByAuto;
    // A day with both reasons is labelled "project" so nothing is counted twice.
    const overtimeSource = overtimeByProject ? "project" : (overtimeByAuto ? "auto" : null);
    let countedSeconds, overtimeSeconds = 0, uncountedOvertimeSeconds = 0;
    if (overtimeApproved) {
      countedSeconds = actualSeconds;
      overtimeSeconds = Math.max(0, actualSeconds - daySeconds);
    } else {
      countedSeconds = Math.min(actualSeconds, daySeconds);
      uncountedOvertimeSeconds = Math.max(0, actualSeconds - daySeconds);
    }

    totalActualSeconds += actualSeconds;
    totalCountedSeconds += countedSeconds;
    totalOvertimeSeconds += overtimeSeconds;
    if (overtimeSource === "auto") totalAutoOvertimeSeconds += overtimeSeconds;
    totalUncountedOvertimeSeconds += uncountedOvertimeSeconds;
    totalRegularWorkSeconds += Math.min(countedSeconds, daySeconds);

    days.push({
      date: dateStr, status: "worked",
      actual_seconds: actualSeconds, counted_seconds: countedSeconds,
      overtime_seconds: overtimeSeconds, overtime_approved: overtimeApproved, overtime_source: overtimeSource,
      uncounted_overtime_seconds: uncountedOvertimeSeconds,
      sign_in_time: times.in_time || null, sign_out_time: times.out_time || null, break_seconds: breakSecs,
    });
  }

  // ---- extra hour-equivalent components (مستحقات مالية / ساعات خارج بصمة / إذن انصراف) ----
  // Use the salary that was ACTUALLY in effect for the reported month, not
  // whatever the employee's current rate is today — a March report always
  // reflects March's rate even after later raises. "All months" reports
  // span many months at once, so there's no single correct historical rate
  // to apply — current rate is used there as the only sensible fallback.
  const reportRateLookup = await buildSalaryRateLookup(db, [employeeId]);
  const reportBaseSalaryLookup = await buildBaseSalaryLookup(db, [employeeId]);
  const rate = isAllMonths ? hourlyRate(emp) : reportRateLookup(employeeId, `${year}-${String(month).padStart(2, "0")}`);
  const financialTotalEGP = finRows.rows.reduce((s, r) => s + Number(r.amount_egp), 0);
  const financialHours = rate > 0 ? financialTotalEGP / rate : 0;

  const offclockHours = offRows.rows.reduce((s, r) => s + Number(r.hours), 0);

  const permissionUsedHours = permRows.rows.reduce((s, r) => s + Number(r.hours), 0);
  let permissionBonusHours;
  if (isAllMonths) {
    // The 2h cap is a PER-MONTH allowance — summing every month's unused
    // portion (including months with zero requests, which still earn the
    // full bonus) instead of applying one flat cap across the whole history.
    const usedByMonth = {};
    for (const r of permRows.rows) {
      const mk = r.date.slice(0, 7);
      usedByMonth[mk] = (usedByMonth[mk] || 0) + Number(r.hours);
    }
    permissionBonusHours = 0;
    let my = Number(firstDay.slice(0, 4)), mm = Number(firstDay.slice(5, 7));
    const endY = Number(lastDay.slice(0, 4)), endM = Number(lastDay.slice(5, 7));
    while (my < endY || (my === endY && mm <= endM)) {
      const mk = `${my}-${String(mm).padStart(2, "0")}`;
      permissionBonusHours += Math.max(0, PERMISSION_MONTHLY_HOURS - (usedByMonth[mk] || 0));
      mm++; if (mm > 12) { mm = 1; my++; }
    }
  } else {
    permissionBonusHours = Math.max(0, PERMISSION_MONTHLY_HOURS - permissionUsedHours);
  }

  const penaltiesTotalEGP = penaltyRows.rows.reduce((s, r) => s + Number(r.amount_egp), 0);
  const bonusesTotalEGP = bonusRows.rows.reduce((s, r) => s + Number(r.amount_egp), 0);
  const bonusesHoursEquivalent = rate > 0 ? bonusesTotalEGP / rate : 0;

  const extraSeconds = Math.round((financialHours + offclockHours + permissionBonusHours) * 3600);
  totalCountedSeconds += extraSeconds;

  const requiredHours = +(requiredSeconds / 3600).toFixed(2);
  const countedHoursFinal = +(totalCountedSeconds / 3600).toFixed(2);
  const hoursDiff = +(countedHoursFinal - requiredHours).toFixed(2);
  const baseSalary = isAllMonths ? (Number(emp.monthly_salary) || 0) : reportBaseSalaryLookup(employeeId, `${year}-${String(month).padStart(2, "0")}`);
  const salaryAdjustment = +(hoursDiff * rate).toFixed(2);
  const finalSalary = +(baseSalary + salaryAdjustment + bonusesTotalEGP - penaltiesTotalEGP).toFixed(2);

  // Attach each day's worked tasks (grouped by which day they had an active
  // segment on, so a multi-day task shows up under every day it was
  // actually worked) — used to fill the "what did they work on" column
  // next to each day's attendance details.
  const dayTasksWithSegments = await attachSegments(db, dayTaskRows.rows);
  const tasksByDate = {};
  for (const t of dayTasksWithSegments) {
    const dk = t.segment_date;
    if (!tasksByDate[dk]) tasksByDate[dk] = [];
    tasksByDate[dk].push({
      id: t.id, name: t.name, description: t.description,
      project: (t.p_code ? (t.p_code + " - " + t.p_name) : (t.project || "")),
      project_type: t.p_code ? (t.category + " / " + t.type + (t.sub_code ? " " + t.sub_code : "") + (t.simple_label ? " (" + t.simple_label + ")" : "")) : null,
      start_time: t.start_time, end_time: t.end_time, paused: !!t.paused,
      segments: t.segments,
    });
  }
  for (const d of days) {
    d.tasks = tasksByDate[d.date] || [];
  }

  // Flag any single attendance session or task segment over 12 hours —
  // almost always means a forgotten sign-out/pause, not real work. Shown
  // as a ⚠️ on that day in the report; admin can review and fix or dismiss.
  const ackRows = await db.execute({ sql: "SELECT * FROM anomaly_acknowledgment WHERE employee_id = ?", args: [employeeId] });
  const ackSet = new Set(ackRows.rows.map((a) => a.anomaly_type + "||" + a.record_id));
  const anomaliesByDate = {};
  const pushAnomaly = (dateKey, obj) => { (anomaliesByDate[dateKey] = anomaliesByDate[dateKey] || []).push(obj); };
  {
    let pendingIn = null;
    for (const e of attRows.rows) {
      if (e.action === "sign_in") {
        if (pendingIn) {
          // Two sign-ins with no sign-out between them — the earlier one's
          // time would otherwise silently vanish from the total instead of
          // being counted. Flag it clearly so it gets fixed, not lost.
          pushAnomaly(pendingIn.date, { type: "unpaired_sign_in", record_id: pendingIn.id, acknowledged: ackSet.has("unpaired_sign_in||" + pendingIn.id) });
        }
        pendingIn = e;
      } else if (e.action === "sign_out" && pendingIn) {
        const secs = Math.floor((new Date(e.created_at + "Z").getTime() - new Date(pendingIn.created_at + "Z").getTime()) / 1000);
        if (secs > LONG_SESSION_SECONDS) {
          pushAnomaly(pendingIn.date, { type: "long_attendance", record_id: pendingIn.id, seconds: secs, acknowledged: ackSet.has("long_attendance||" + pendingIn.id) });
        }
        pendingIn = null;
      }
    }
  }
  for (const t of dayTasksWithSegments) {
    for (const s of (t.segments || [])) {
      if (!s.ended_at) continue;
      const secs = Math.floor((new Date(s.ended_at + "Z").getTime() - new Date(s.created_at + "Z").getTime()) / 1000);
      if (secs > LONG_SESSION_SECONDS) {
        pushAnomaly(s.date, { type: "long_task_segment", record_id: s.id, seconds: secs, acknowledged: ackSet.has("long_task_segment||" + s.id) });
      }
    }
  }
  for (const d of days) {
    d.anomalies = anomaliesByDate[d.date] || [];
  }

  return json({
    employee: publicEmployee(emp),
    year: isAllMonths ? null : year,
    month: isAllMonths ? "all" : month,
    range: { start: firstDay, end: lastDay },
    days,
    totals: {
      counted_seconds: totalCountedSeconds,
      counted_hours: countedHoursFinal,
      actual_seconds: totalActualSeconds,
      actual_hours: +(totalActualSeconds / 3600).toFixed(2),
      regular_work_hours: +(totalRegularWorkSeconds / 3600).toFixed(2),
      leave_credit_hours: +(totalLeaveCreditSeconds / 3600).toFixed(2),
      overtime_seconds: totalOvertimeSeconds,
      overtime_hours: +(totalOvertimeSeconds / 3600).toFixed(2),
      overtime_auto_hours: +(totalAutoOvertimeSeconds / 3600).toFixed(2),
      overtime_project_hours: +((totalOvertimeSeconds - totalAutoOvertimeSeconds) / 3600).toFixed(2),
      uncounted_overtime_hours: +(totalUncountedOvertimeSeconds / 3600).toFixed(2),
      absent_days: absentDays,
      absent_hours_deducted: +(absentDays * dayHours).toFixed(2),
      leave_days_casual: leaveDaysCasual,
      leave_days_annual: leaveDaysAnnual,
      leave_days_sick: leaveDaysSick,
      holiday_bonus_hours: +(totalHolidayBonusSeconds / 3600).toFixed(2),
      holiday_actual_hours: +(totalHolidayBonusSeconds / 3600).toFixed(2),
      holiday_counted_hours: +((totalHolidayBonusSeconds * 2) / 3600).toFixed(2),
      holiday_off_hours: +(totalHolidayOffSeconds / 3600).toFixed(2),
      weekend_bonus_hours: +(totalWeekendBonusSeconds / 3600).toFixed(2),
      weekend_actual_hours: +(totalWeekendBonusSeconds / 3600).toFixed(2),
      weekend_counted_hours: +((totalWeekendBonusSeconds * 2) / 3600).toFixed(2),
      holiday_normal_hours: +(totalHolidayNormalSeconds / 3600).toFixed(2),
      weekend_normal_hours: +(totalWeekendNormalSeconds / 3600).toFixed(2),
      holiday_work_pending_count: holidayWorkPendingCount,
      required_hours: requiredHours,
    },
    late_arrivals: {
      count: lateRows.rows.length,
      list: lateRows.rows.map((l) => ({ date: l.date, arrival_time: l.arrival_time, status: l.status })),
    },
    deliveries: await (async () => {
      const withSegments = await attachSegments(db, deadlineTaskRows.rows);
      const withStatus = await attachDeliveryStatus(db, withSegments);
      let onTime = 0, onTimeBuffer = 0, late = 0;
      const list = withStatus.map((t) => {
        if (t.delivery.status === "on_time") onTime++;
        else if (t.delivery.status === "on_time_buffer") onTimeBuffer++;
        else if (t.delivery.status === "late") late++;
        return {
          task_name: t.name, project: t.project, date: t.date,
          status: t.delivery.status, deadline_display: t.delivery.deadline_display,
          delay_seconds: t.delivery.delay_seconds || 0, delta_seconds: t.delivery.delta_seconds || 0, actual_delivery_display: t.delivery.actual_delivery_display || null,
        };
      });
      return { total: withStatus.length, on_time: onTime, on_time_buffer: onTimeBuffer, late, list };
    })(),
    extras: {
      hourly_rate: +rate.toFixed(2),
      financial_total_egp: +financialTotalEGP.toFixed(2),
      financial_hours: +financialHours.toFixed(2),
      offclock_hours: +offclockHours.toFixed(2),
      permission_monthly_limit: PERMISSION_MONTHLY_HOURS,
      permission_used_hours: +permissionUsedHours.toFixed(2),
      permission_bonus_hours: +permissionBonusHours.toFixed(2),
      penalties_total_egp: +penaltiesTotalEGP.toFixed(2),
      bonuses_total_egp: +bonusesTotalEGP.toFixed(2),
      bonuses_hours_equivalent: +bonusesHoursEquivalent.toFixed(2),
    },
    salary: {
      base_salary: baseSalary,
      work_days_per_month: Number(emp.work_days_per_month) || 0,
      daily_work_hours: dayHours,
      hourly_rate: +rate.toFixed(2),
      required_hours: requiredHours,
      counted_hours: countedHoursFinal,
      hours_diff: hoursDiff,
      salary_adjustment: salaryAdjustment,
      penalties_total_egp: +penaltiesTotalEGP.toFixed(2),
      bonuses_total_egp: +bonusesTotalEGP.toFixed(2),
      final_salary: finalSalary,
    },
    leave_balance: {
      casual: (Number(emp.casual_balance) || 0) + (Number(emp.casual_extra_used) || 0),
      annual: (Number(emp.annual_balance) || 0) + (Number(emp.annual_extra_used) || 0),
      sick: emp.sick_balance,
    },
    project_hours: buildProjectHoursByType(projectRows.rows),
  });
}

// Groups flat (code,name,category,type,sub_code,total_seconds) rows into
// project -> type-variant hierarchy, so "how many hours on this project
// overall" and "how many hours on each type of it" are both available.
function buildProjectHoursByType(rows) {
  const byProject = {};
  for (const r of rows) {
    const key = r.code + " - " + r.name;
    if (!byProject[key]) byProject[key] = { project: key, total_seconds: 0, types: {} };
    byProject[key].total_seconds += Number(r.total_seconds) || 0;
    const typeLabel = r.category + " / " + r.type + (r.sub_code ? " " + r.sub_code : "") + (r.simple_label ? " (" + r.simple_label + ")" : "");
    if (!byProject[key].types[typeLabel]) byProject[key].types[typeLabel] = { type: typeLabel, seconds: 0, task_count: 0 };
    byProject[key].types[typeLabel].seconds += Number(r.total_seconds) || 0;
    byProject[key].types[typeLabel].task_count += Number(r.task_count) || 0;
  }
  return Object.values(byProject)
    .map((p) => ({
      project: p.project,
      hours: +(p.total_seconds / 3600).toFixed(2),
      types: Object.values(p.types)
        .map((t) => ({ type: t.type, hours: +(t.seconds / 3600).toFixed(2), task_count: t.task_count }))
        .sort((a, b) => b.hours - a.hours),
    }))
    .sort((a, b) => b.hours - a.hours);
}

// Company-wide project hours — sums task time across ALL employees for the
// given month, with a per-employee breakdown inside each project.
// Project cost & profitability — labor cost is computed per employee
// (hours worked on the project × that employee's own hourly rate), summed
// per project group (code+name). External expenses add on top; the
// project's set price minus (labor + external expenses) = profit/loss.
// mode "total" ignores the month entirely (all-time); mode "monthly" scopes
// tasks and expenses to the given month.
async function profitLossReport(db, monthStr) {
  const month = monthLikePattern(monthStr);
  const res = await db.execute({
    sql: `SELECT ct.*, c.name as created_by_name FROM company_transactions ct
          LEFT JOIN employees c ON c.id = ct.created_by
          WHERE ct.date LIKE ? ORDER BY ct.date DESC, ct.id DESC`,
    args: [month],
  });
  let totalIncome = 0, totalExpense = 0;
  for (const r of res.rows) {
    if (r.type === "income") totalIncome += Number(r.amount_egp);
    else totalExpense += Number(r.amount_egp);
  }
  const net = +(totalIncome - totalExpense).toFixed(2);
  return json({
    month: monthStr === "all" ? "all" : month.replace("%", ""),
    total_income_egp: +totalIncome.toFixed(2),
    total_expense_egp: +totalExpense.toFixed(2),
    net_profit_loss_egp: net,
    transactions: res.rows,
  });
}

// Pre-fetches every salary_history row for the given employees, then hands
// back a fast rateForEmployeeMonth(employeeId, 'YYYY-MM') lookup — the
// LATEST history entry with effective_month <= that month, i.e. whatever
// rate was actually in effect during that specific calendar month.
async function buildSalaryRateLookup(db, employeeIds) {
  if (!employeeIds.length) return () => 0;
  const placeholders = employeeIds.map(() => "?").join(",");
  const res = await db.execute({
    sql: `SELECT * FROM salary_history WHERE employee_id IN (${placeholders}) ORDER BY employee_id ASC, effective_month ASC`,
    args: employeeIds,
  });
  const byEmployee = {};
  for (const r of res.rows) {
    if (!byEmployee[r.employee_id]) byEmployee[r.employee_id] = [];
    byEmployee[r.employee_id].push(r);
  }
  return function rateForEmployeeMonth(employeeId, monthStr) {
    const history = byEmployee[employeeId];
    if (!history || !history.length) return 0;
    let best = history[0];
    for (const h of history) {
      if (h.effective_month <= monthStr) best = h; else break;
    }
    return hourlyRate({ monthly_salary: best.monthly_salary, work_days_per_month: best.work_days_per_month, daily_work_hours: best.daily_work_hours });
  };
}

// Same historical resolution as buildSalaryRateLookup above, but returns the
// raw monthly_salary figure instead of the derived hourly rate — used for
// the report's "Base Salary" / "Final Salary" figures, which need the
// actual EGP amount that was on record for the reported month, not just
// its hourly equivalent. A separate function so buildSalaryRateLookup's
// existing return contract (a plain rate number) stays unchanged for its
// other caller (projectCostReportData).
async function buildBaseSalaryLookup(db, employeeIds) {
  if (!employeeIds.length) return () => 0;
  const placeholders = employeeIds.map(() => "?").join(",");
  const res = await db.execute({
    sql: `SELECT * FROM salary_history WHERE employee_id IN (${placeholders}) ORDER BY employee_id ASC, effective_month ASC`,
    args: employeeIds,
  });
  const byEmployee = {};
  for (const r of res.rows) {
    if (!byEmployee[r.employee_id]) byEmployee[r.employee_id] = [];
    byEmployee[r.employee_id].push(r);
  }
  return function baseSalaryForEmployeeMonth(employeeId, monthStr) {
    const history = byEmployee[employeeId];
    if (!history || !history.length) return 0;
    let best = history[0];
    for (const h of history) {
      if (h.effective_month <= monthStr) best = h; else break;
    }
    return Number(best.monthly_salary) || 0;
  };
}

async function projectCostReportData(db, isMonthly, firstDay, lastDay) {
  let segSql = `SELECT p.code, p.name, p.category, p.type, p.sub_code, p.simple_label,
                       t.employee_id, e.name as employee_name, e.emp_code,
                       ts.date as seg_date, ts.created_at as seg_start, ts.ended_at as seg_end
                FROM task_segments ts
                JOIN tasks t ON t.id = ts.task_id
                JOIN employees e ON e.id = t.employee_id
                JOIN projects p ON p.id = t.project_id
                WHERE ts.ended_at IS NOT NULL AND t.deleted_at IS NULL`;
  const segArgs = [];
  if (isMonthly) { segSql += " AND ts.date BETWEEN ? AND ?"; segArgs.push(firstDay, lastDay); }
  const segRows = await db.execute({ sql: segSql, args: segArgs });

  let expSql = "SELECT * FROM project_expenses";
  const expArgs = [];
  if (isMonthly) { expSql += " WHERE date BETWEEN ? AND ?"; expArgs.push(firstDay, lastDay); }
  const [expRows, costRows] = await Promise.all([
    db.execute({ sql: expSql, args: expArgs }),
    db.execute("SELECT * FROM project_costs"),
  ]);

  const employeeIds = [...new Set(segRows.rows.map((r) => r.employee_id))];
  const rateForMonth = await buildSalaryRateLookup(db, employeeIds);

  const byProject = {};
  const key = (code, name) => code + "||" + name.trim().toLowerCase();
  const ensure = (code, name) => {
    const k = key(code, name);
    if (!byProject[k]) byProject[k] = {
      project_code: code, project_name: name,
      labor_cost_egp: 0, employees: {}, // keyed by employee_id, one row per employee (merged across months)
      external_expenses_egp: 0, expenses: [],
      price_egp: 0, price_breakdown: [],
      types: {},
    };
    return byProject[k];
  };
  const ensureType = (g, typeLabel) => {
    if (!g.types[typeLabel]) g.types[typeLabel] = { type: typeLabel, labor_cost_egp: 0, employees: {}, external_expenses_egp: 0, expenses: [], price_egp: 0 };
    return g.types[typeLabel];
  };
  const ensureEmployee = (bucket, r) => {
    if (!bucket.employees[r.employee_id]) bucket.employees[r.employee_id] = { employee_id: r.employee_id, emp_code: r.emp_code, name: r.employee_name, hours: 0, cost_egp: 0 };
    return bucket.employees[r.employee_id];
  };

  for (const r of segRows.rows) {
    const g = ensure(r.code, r.name);
    const segMonth = r.seg_date.slice(0, 7); // 'YYYY-MM' — the exact month this segment happened
    const rate = rateForMonth(r.employee_id, segMonth); // the rate ACTUALLY in effect that month, not today's rate
    const durationSeconds = Math.max(0, Math.floor((new Date(r.seg_end + "Z").getTime() - new Date(r.seg_start + "Z").getTime()) / 1000));
    const hours = durationSeconds / 3600;
    const cost = hours * rate;
    g.labor_cost_egp += cost;
    const empEntry = ensureEmployee(g, r);
    empEntry.hours += hours;
    empEntry.cost_egp += cost;

    // Same figures, broken down by this specific variant (category/type/sub_code).
    const typeLabel = r.category + " / " + r.type + (r.sub_code ? " " + r.sub_code : "") + (r.simple_label ? " (" + r.simple_label + ")" : "");
    const ty = ensureType(g, typeLabel);
    ty.labor_cost_egp += cost;
    const tyEmpEntry = ensureEmployee(ty, r);
    tyEmpEntry.hours += hours;
    tyEmpEntry.cost_egp += cost;
  }
  for (const r of expRows.rows) {
    const g = ensure(r.project_code, r.project_name);
    g.external_expenses_egp += Number(r.amount_egp); // always counts toward the whole-project total
    const expEntry = { id: r.id, amount_egp: Number(r.amount_egp), description: r.description, date: r.date, project_type: r.project_type || null };
    g.expenses.push(expEntry);
    if (r.project_type) {
      // Also tagged to one specific type — counts toward that type's own view too.
      const ty = ensureType(g, r.project_type);
      ty.external_expenses_egp += Number(r.amount_egp);
      ty.expenses.push(expEntry);
    }
  }
  for (const r of costRows.rows) {
    const g = ensure(r.project_code, r.project_name);
    g.price_egp += Number(r.cost_egp); // whole-project price = sum of every price entry, type-specific or general
    g.price_breakdown.push({ project_type: r.project_type || null, cost_egp: Number(r.cost_egp), details: r.details });
    if (r.project_type) {
      const ty = ensureType(g, r.project_type);
      ty.price_egp += Number(r.cost_egp);
    }
  }

  const finalizeEmployees = (employeesObj) => Object.values(employeesObj).map((e) => {
    const hours = +e.hours.toFixed(2);
    const cost = +e.cost_egp.toFixed(2);
    // Display rate = cost/hours — an exact weighted average across whatever
    // months this employee worked at, in the rare case a raise landed
    // mid-task. The underlying cost total is always exact either way.
    const rate = hours > 0 ? +(cost / hours).toFixed(2) : 0;
    return { employee_id: e.employee_id, emp_code: e.emp_code, name: e.name, hours, hourly_rate: rate, cost_egp: cost };
  }).sort((a, b) => b.cost_egp - a.cost_egp);

  return Object.values(byProject).map((g) => {
    const laborCost = +g.labor_cost_egp.toFixed(2);
    const externalExp = +g.external_expenses_egp.toFixed(2);
    const actualCost = +(laborCost + externalExp).toFixed(2);
    const totalPrice = +g.price_egp.toFixed(2);
    const profitLoss = +(totalPrice - actualCost).toFixed(2);
    // Per-type view: this variant's OWN labor cost, its OWN tagged external
    // expenses, and its OWN tagged price entry (0 if none was ever set for
    // it specifically) — a real narrowed slice, not just a shared total.
    const types = Object.values(g.types).map((ty) => {
      const tyLaborCost = +ty.labor_cost_egp.toFixed(2);
      const tyExternalExp = +ty.external_expenses_egp.toFixed(2);
      const tyActualCost = +(tyLaborCost + tyExternalExp).toFixed(2);
      const tyPrice = +ty.price_egp.toFixed(2);
      return {
        type: ty.type,
        labor_cost_egp: tyLaborCost,
        external_expenses_egp: tyExternalExp,
        actual_cost_egp: tyActualCost,
        price_egp: tyPrice,
        profit_loss_egp: +(tyPrice - tyActualCost).toFixed(2),
        employees: finalizeEmployees(ty.employees),
        expenses: ty.expenses.sort((a, b) => (a.date < b.date ? 1 : -1)),
      };
    }).sort((a, b) => b.labor_cost_egp - a.labor_cost_egp);
    return {
      project_code: g.project_code, project_name: g.project_name,
      price_egp: totalPrice,
      price_breakdown: g.price_breakdown,
      labor_cost_egp: laborCost,
      external_expenses_egp: externalExp,
      actual_cost_egp: actualCost,
      profit_loss_egp: profitLoss,
      employees: finalizeEmployees(g.employees),
      expenses: g.expenses.sort((a, b) => (a.date < b.date ? 1 : -1)),
      types,
    };
  }).sort((a, b) => a.project_code.localeCompare(b.project_code));
}

async function projectCostReport(db, mode, monthStr) {
  const isMonthly = mode === "monthly";
  let firstDay = null, lastDay = null, year = null, month = null;
  if (isMonthly) {
    const now = new Date();
    if (monthStr && /^\d{4}-\d{2}$/.test(monthStr)) {
      [year, month] = monthStr.split("-").map(Number);
    } else {
      const p = cairoParts(now);
      year = Number(p.y); month = Number(p.m);
    }
    firstDay = `${year}-${String(month).padStart(2, "0")}-01`;
    const lastDayNum = daysInMonth(year, month);
    lastDay = `${year}-${String(month).padStart(2, "0")}-${String(lastDayNum).padStart(2, "0")}`;
  }
  const projects = await projectCostReportData(db, isMonthly, firstDay, lastDay);
  return json({ mode: isMonthly ? "monthly" : "total", year, month, projects });
}

async function clientFinancialReport(db, clientCode, monthStr) {
  if (!clientCode) return err("client_code required");
  const clientRes = await db.execute({ sql: "SELECT * FROM clients WHERE client_code = ?", args: [clientCode] });
  const client = clientRes.rows[0] || { client_code: clientCode, client_name: null };

  // Reuse the all-time cost report, then narrow to this client's projects
  // (matched by the code prefix — the first 2 digits are the client code).
  const full = await projectCostReportData(db, false, null, null);
  const clientProjects = full.filter((p) => String(p.project_code).slice(0, 2) === clientCode);

  const isAll = monthStr === "all" || !monthStr;
  let monthFirst = null, monthLast = null;
  if (!isAll) {
    const [y, m] = monthStr.split("-").map(Number);
    monthFirst = `${y}-${String(m).padStart(2, "0")}-01`;
    monthLast = `${y}-${String(m).padStart(2, "0")}-${String(daysInMonth(y, m)).padStart(2, "0")}`;
  }

  // Pull each project's own row (for its delivered_at / active status) to
  // know delivery counts and to compute the "delivered within this month"
  // percentage of total client value.
  const projRows = await db.execute({
    sql: "SELECT DISTINCT code, name, active, delivered_at FROM projects WHERE substr(code,1,2) = ?",
    args: [clientCode],
  });
  const statusByKey = {};
  for (const r of projRows.rows) {
    const k = r.code + "||" + r.name.trim().toLowerCase();
    if (!statusByKey[k]) statusByKey[k] = { active: !!r.active, delivered_at: r.delivered_at };
    else if (r.delivered_at) statusByKey[k].delivered_at = r.delivered_at; // any variant delivered counts as delivered
  }

  let totalPrice = 0, totalLabor = 0, totalExternal = 0, totalActual = 0, deliveredCount = 0;
  let deliveredInMonthValue = 0;
  const projects = clientProjects.map((p) => {
    const k = p.project_code + "||" + p.project_name.trim().toLowerCase();
    const st = statusByKey[k] || {};
    const isDelivered = !!st.delivered_at;
    totalPrice += p.price_egp || 0;
    totalLabor += p.labor_cost_egp || 0;
    totalExternal += p.external_expenses_egp || 0;
    totalActual += p.actual_cost_egp || 0;
    if (isDelivered) deliveredCount++;
    if (isDelivered && !isAll && st.delivered_at.slice(0, 10) >= monthFirst && st.delivered_at.slice(0, 10) <= monthLast) {
      deliveredInMonthValue += p.price_egp || 0;
    }
    return {
      project_code: p.project_code, project_name: p.project_name,
      price_egp: p.price_egp, labor_cost_egp: p.labor_cost_egp, external_expenses_egp: p.external_expenses_egp,
      actual_cost_egp: p.actual_cost_egp, profit_loss_egp: p.profit_loss_egp,
      active: st.active !== undefined ? st.active : true, delivered_at: st.delivered_at || null,
    };
  }).sort((a, b) => a.project_code.localeCompare(b.project_code));

  return json({
    client, month: isAll ? "all" : monthStr,
    projects,
    totals: {
      project_count: projects.length, delivered_count: deliveredCount,
      total_price_egp: +totalPrice.toFixed(2), total_labor_cost_egp: +totalLabor.toFixed(2),
      total_external_expenses_egp: +totalExternal.toFixed(2), total_actual_cost_egp: +totalActual.toFixed(2),
      total_profit_loss_egp: +(totalPrice - totalActual).toFixed(2),
    },
    month_delivered_value_egp: isAll ? null : +deliveredInMonthValue.toFixed(2),
    month_delivered_percentage: (!isAll && totalPrice > 0) ? +((deliveredInMonthValue / totalPrice) * 100).toFixed(1) : null,
  });
}

async function projectsReport(db, monthStr) {
  const isAll = monthStr === "all";
  let year, month, firstDay, lastDay;
  if (!isAll) {
    const now = new Date();
    if (monthStr && /^\d{4}-\d{2}$/.test(monthStr)) {
      [year, month] = monthStr.split("-").map(Number);
    } else {
      const p = cairoParts(now);
      year = Number(p.y); month = Number(p.m);
    }
    firstDay = `${year}-${String(month).padStart(2, "0")}-01`;
    const lastDayNum = daysInMonth(year, month);
    lastDay = `${year}-${String(month).padStart(2, "0")}-${String(lastDayNum).padStart(2, "0")}`;
  }

  let sql = `SELECT p.code, p.name, p.category, p.type, p.sub_code, p.simple_label,
                 t.employee_id, e.name as employee_name, e.emp_code,
                 SUM(COALESCE(t.duration,0)) as total_seconds, COUNT(*) as task_count
          FROM tasks t
          JOIN employees e ON e.id = t.employee_id
          JOIN projects p ON p.id = t.project_id`;
  const args = [];
  if (!isAll) { sql += " WHERE t.date BETWEEN ? AND ?"; args.push(firstDay, lastDay); }
  sql += " GROUP BY p.code, p.name, p.category, p.type, p.sub_code, t.employee_id ORDER BY p.code ASC, p.name COLLATE NOCASE ASC, total_seconds DESC";
  const res = await db.execute({ sql, args });

  const byProject = {};
  for (const r of res.rows) {
    const projKey = r.code + " - " + r.name;
    if (!byProject[projKey]) byProject[projKey] = { project: projKey, total_seconds: 0, variants: {} };
    byProject[projKey].total_seconds += Number(r.total_seconds) || 0;

    const typeLabel = r.category + " / " + r.type + (r.sub_code ? " " + r.sub_code : "") + (r.simple_label ? " (" + r.simple_label + ")" : "");
    const variants = byProject[projKey].variants;
    if (!variants[typeLabel]) variants[typeLabel] = { type: typeLabel, total_seconds: 0, employees: [] };
    variants[typeLabel].total_seconds += Number(r.total_seconds) || 0;
    variants[typeLabel].employees.push({
      employee_id: r.employee_id, emp_code: r.emp_code, name: r.employee_name,
      hours: +((Number(r.total_seconds) || 0) / 3600).toFixed(2),
      task_count: Number(r.task_count) || 0,
    });
  }

  const projects = Object.values(byProject)
    .map((p) => ({
      project: p.project,
      hours: +(p.total_seconds / 3600).toFixed(2),
      types: Object.values(p.variants)
        .map((v) => ({ type: v.type, hours: +(v.total_seconds / 3600).toFixed(2), employees: v.employees }))
        .sort((a, b) => b.hours - a.hours),
    }))
    .sort((a, b) => b.hours - a.hours);

  return json({ year, month, projects });
}

// ---------------------------------------------------------------- admin

function pinOkShared(env, body) {
  return !!env.ADMIN_PIN && !!body.pin && String(body.pin) === String(env.ADMIN_PIN);
}

// Loads just {id, name} for a target employee — the minimal shape the
// reused signIn/signOut/pauseTask/longPauseTask/endTask/resumeTask
// functions need, so an admin can trigger them "as" that employee while
// every row they write still belongs to the employee, exactly as if the
// employee had clicked the button themselves.
async function loadTargetEmployee(db, employeeId) {
  const res = await db.execute({ sql: "SELECT id, name FROM employees WHERE id = ?", args: [employeeId] });
  return res.rows[0] || null;
}

// Audit trail for every admin-triggered live action on an employee's
// attendance/tasks from Team Overview — separate from day_edit_log (which
// is specifically for editing an existing recorded time) since these are
// new live actions, not edits to a past value.
async function logAdminAction(db, employeeId, actionType, detail, adminId) {
  await db.execute({
    sql: "INSERT INTO admin_action_log (employee_id, action_type, detail, performed_by) VALUES (?,?,?,?)",
    args: [employeeId, actionType, detail, adminId],
  });
}

// Current Auto Overtime switch for an employee (latest change wins). Falls back
// to "off" if schema_v30 hasn't been applied yet.
async function getAutoOvertimeState(db, empId) {
  try {
    const r = await db.execute({
      sql: "SELECT enabled, effective_from FROM employee_overtime_policy WHERE employee_id = ? ORDER BY effective_from DESC, id DESC LIMIT 1",
      args: [empId],
    });
    const row = r.rows[0];
    return { enabled: row ? Number(row.enabled) === 1 : false, effective_from: row ? row.effective_from : null };
  } catch (e) {
    return { enabled: false, effective_from: null };
  }
}

// Opens a pending holiday-work request for every worked weekly-off /
// official-holiday date (from the rule's start date) that doesn't have one
// yet — covers sign-ins that predate this feature going live, admin-made day
// edits, and holidays added after the fact. Idempotent (UNIQUE employee+date)
// and silent (no notification flood). Called whenever the admin loads the list.
async function ensureHolidayWorkRequests(db) {
  const today = cairoDateStr();
  const [signIns, holidays, existing] = await Promise.all([
    db.execute({ sql: "SELECT DISTINCT employee_id, date FROM attendance WHERE action = 'sign_in' AND date >= ? AND date <= ?", args: [HOLIDAY_RULE_START, today] }),
    db.execute({ sql: "SELECT date, label FROM official_holidays WHERE date >= ?", args: [HOLIDAY_RULE_START] }),
    db.execute({ sql: "SELECT employee_id, date FROM holiday_work_requests WHERE date >= ?", args: [HOLIDAY_RULE_START] }),
  ]);
  const holidayLabel = {};
  for (const h of holidays.rows) holidayLabel[h.date] = h.label || null;
  const have = new Set(existing.rows.map((r) => r.employee_id + "|" + r.date));
  for (const s of signIns.rows) {
    if (have.has(s.employee_id + "|" + s.date)) continue;
    const weekend = isWeekendStr(s.date);
    const isHoliday = Object.prototype.hasOwnProperty.call(holidayLabel, s.date);
    if (!weekend && !isHoliday) continue;
    await db.execute({
      sql: "INSERT OR IGNORE INTO holiday_work_requests (employee_id, date, day_kind, holiday_label) VALUES (?,?,?,?)",
      args: [s.employee_id, s.date, weekend ? "weekend" : "official_holiday", weekend ? null : holidayLabel[s.date]],
    });
  }
}

async function handleAdmin(db, admin, path, method, body, url, env) {
  // Lightweight PIN check — lets the UI unlock a sensitive screen once (e.g.
  // Team Overview → Manage) instead of asking for the PIN on every click.
  // The actions inside still send the PIN themselves, so the server stays
  // the one enforcing it on every write.
  if (path === "/api/admin/verify-pin" && method === "POST") {
    if (!pinOkShared(env, body || {})) return err("كود الأمان غلط", 403);
    return json({ ok: true });
  }

  if (path === "/api/admin/employees" && method === "GET") {
    const res = await db.execute("SELECT * FROM employees WHERE is_active = 1 ORDER BY emp_code ASC");
    const salaryMap = await getCurrentSalaryMap(db, res.rows.map((e) => e.id));
    return json({ employees: res.rows.map((e) => adminEmployeeView(e, salaryMap[e.id])) });
  }

  if (path === "/api/admin/employees/status" && method === "GET") {
    return await adminEmployeesStatus(db);
  }

  // ---------- live control from Team Overview: admin acts on an employee's
  // behalf (sign in/out, end/pause/long-pause a task). Every action reuses
  // the exact same core function the employee's own button calls — so the
  // data and every downstream calculation stay identical — and is PIN
  // protected, logged to admin_action_log for accountability, and sends the
  // employee a notification explaining what happened and who did it (which
  // also doubles as the "wake up and resync" signal their own screen picks
  // up on the next notification poll). ----------
  if (path.match(/^\/api\/admin\/employees\/(\d+)\/open-tasks$/) && method === "GET") {
    const empId = Number(path.match(/^\/api\/admin\/employees\/(\d+)\/open-tasks$/)[1]);
    const res = await db.execute({
      sql: "SELECT * FROM tasks WHERE employee_id = ? AND end_time IS NULL AND deleted_at IS NULL ORDER BY created_at ASC",
      args: [empId],
    });
    return json({ tasks: await attachDeliveryStatus(db, await attachSegments(db, res.rows)) });
  }

  const forceSignInMatch = path.match(/^\/api\/admin\/employees\/(\d+)\/force-signin$/);
  if (forceSignInMatch && method === "POST") {
    if (!pinOk(body)) return err("كود الأمان غلط", 403);
    const target = await loadTargetEmployee(db, Number(forceSignInMatch[1]));
    if (!target) return err("Employee not found", 404);
    const result = await signIn(db, target);
    if (result.status && result.status >= 400) return result;
    await logAdminAction(db, target.id, "force_signin", "سجّل الإدمن حضور " + target.name + " نيابةً عنه", admin.id);
    await createNotification(db, target.id, "admin_force_signin", "تسجيل حضور بواسطة الإدارة", "الإدارة سجّلت حضورك الآن", "attendance", 0);
    return result;
  }

  const forceSignOutMatch = path.match(/^\/api\/admin\/employees\/(\d+)\/force-signout$/);
  if (forceSignOutMatch && method === "POST") {
    if (!pinOk(body)) return err("كود الأمان غلط", 403);
    const target = await loadTargetEmployee(db, Number(forceSignOutMatch[1]));
    if (!target) return err("Employee not found", 404);
    const result = await signOut(db, target);
    if (result.status && result.status >= 400) return result;
    await logAdminAction(db, target.id, "force_signout", "سجّل الإدمن انصراف " + target.name + " نيابةً عنه", admin.id);
    await createNotification(db, target.id, "admin_force_signout", "تسجيل انصراف بواسطة الإدارة", "الإدارة سجّلت انصرافك الآن", "attendance", 0);
    return result;
  }

  const forceTaskEndMatch = path.match(/^\/api\/admin\/employees\/(\d+)\/tasks\/(\d+)\/force-end$/);
  if (forceTaskEndMatch && method === "POST") {
    if (!pinOk(body)) return err("كود الأمان غلط", 403);
    const target = await loadTargetEmployee(db, Number(forceTaskEndMatch[1]));
    if (!target) return err("Employee not found", 404);
    const taskId = Number(forceTaskEndMatch[2]);
    const result = await endTask(db, target, taskId, body);
    if (result.status && result.status >= 400) return result;
    await logAdminAction(db, target.id, "force_task_end", "أنهى الإدمن تاسك رقم " + taskId + " لـ " + target.name, admin.id);
    await createNotification(db, target.id, "admin_force_task_end", "تم إنهاء تاسك بواسطة الإدارة", "الإدارة أنهت تاسك كان شغال عندك", "task", taskId);
    return result;
  }

  const forceTaskPauseMatch = path.match(/^\/api\/admin\/employees\/(\d+)\/tasks\/(\d+)\/force-pause$/);
  if (forceTaskPauseMatch && method === "POST") {
    if (!pinOk(body)) return err("كود الأمان غلط", 403);
    const target = await loadTargetEmployee(db, Number(forceTaskPauseMatch[1]));
    if (!target) return err("Employee not found", 404);
    const taskId = Number(forceTaskPauseMatch[2]);
    const result = await pauseTask(db, target, taskId);
    if (result.status && result.status >= 400) return result;
    await logAdminAction(db, target.id, "force_task_pause", "وقّف الإدمن تاسك رقم " + taskId + " لـ " + target.name + " (وقوف مؤقت)", admin.id);
    await createNotification(db, target.id, "admin_force_task_pause", "تم إيقاف تاسك مؤقتًا بواسطة الإدارة", "الإدارة وقفت تاسك كان شغال عندك مؤقتًا", "task", taskId);
    return result;
  }

  const forceTaskLongPauseMatch = path.match(/^\/api\/admin\/employees\/(\d+)\/tasks\/(\d+)\/force-long-pause$/);
  if (forceTaskLongPauseMatch && method === "POST") {
    if (!pinOk(body)) return err("كود الأمان غلط", 403);
    const target = await loadTargetEmployee(db, Number(forceTaskLongPauseMatch[1]));
    if (!target) return err("Employee not found", 404);
    const taskId = Number(forceTaskLongPauseMatch[2]);
    const result = await longPauseTask(db, target, taskId, body);
    if (result.status && result.status >= 400) return result;
    await logAdminAction(db, target.id, "force_task_long_pause", "وقّف الإدمن تاسك رقم " + taskId + " لـ " + target.name + " (وقوف طويل) — اتفتح طلب تمديد ميعاد", admin.id);
    await createNotification(db, target.id, "admin_force_task_pause", "تم إيقاف تاسك بواسطة الإدارة (وقوف طويل)", "الإدارة وقفت تاسك كان شغال عندك وقوف طويل — هيتفتح طلب تمديد ميعاد تلقائيًا", "task", taskId);
    return result;
  }

  if (path === "/api/admin/birthdays" && method === "GET") {
    return await adminBirthdays(db);
  }

  if (path === "/api/admin/tasks-by-day" && method === "GET") {
    return await adminTasksByDay(db, url.searchParams.get("employee_id"), url.searchParams.get("date"));
  }

  if (path === "/api/admin/tasks-by-month" && method === "GET") {
    return await adminTasksByMonth(db, url.searchParams.get("employee_id"), url.searchParams.get("month"));
  }

  if (path === "/api/admin/check-deadline-conflict" && method === "GET") {
    const empId = url.searchParams.get("employee_id");
    const dateStr = url.searchParams.get("date");
    if (!empId || !dateStr) return err("employee_id و date مطلوبين");
    const reasons = [];
    if (isWeekendStr(dateStr)) reasons.push("اليوم ده إجازة أسبوعية (جمعة/سبت)");
    const holRes = await db.execute({ sql: "SELECT * FROM official_holidays WHERE date = ?", args: [dateStr] });
    if (holRes.rows[0]) reasons.push("اليوم ده إجازة رسمية: " + (holRes.rows[0].name || ""));
    const leaveRes = await db.execute({
      sql: "SELECT * FROM leave_requests WHERE employee_id = ? AND status = 'approved' AND date <= ? AND COALESCE(end_date, date) >= ?",
      args: [Number(empId), dateStr, dateStr],
    });
    if (leaveRes.rows[0]) reasons.push("الموظف في إجازة معتمدة (" + (leaveRes.rows[0].type === "casual" ? "عارضة" : "اعتيادية") + ") في اليوم ده");
    return json({ has_conflict: reasons.length > 0, reasons });
  }

  const setDeadlineMatch = path.match(/^\/api\/admin\/tasks\/(\d+)\/deadline$/);
  if (setDeadlineMatch && method === "PATCH") {
    const taskId = Number(setDeadlineMatch[1]);
    if (body.no_deadline_needed) {
      // Explicit "this task doesn't need a deadline" — distinct from simply
      // not having set one yet, so it sits in its own bucket everywhere
      // (Set Deadlines screen, Delivery Status report) instead of looking
      // like a pending/overdue task.
      await db.execute({
        sql: "UPDATE tasks SET deadline_at = NULL, no_deadline_needed = 1, deadline_set_by = ?, deadline_set_at = datetime('now') WHERE id = ?",
        args: [admin.id, taskId],
      });
    } else {
      const missing = requireFields(body, ["deadline_date", "deadline_hour"]);
      if (missing) return err(`Missing field: ${missing}`);
      const deadlineAt = cairoLocalToUtcString(body.deadline_date, body.deadline_hour);
      await db.execute({
        sql: "UPDATE tasks SET deadline_at = ?, no_deadline_needed = 0, deadline_set_by = ?, deadline_set_at = datetime('now') WHERE id = ?",
        args: [deadlineAt, admin.id, taskId],
      });
    }
    const updated = await db.execute({ sql: "SELECT * FROM tasks WHERE id = ?", args: [taskId] });
    if (!updated.rows[0]) return err("Task not found", 404);
    return json({ task: (await attachDeliveryStatus(db, await attachSegments(db, updated.rows)))[0] });
  }

  const adminAttachListMatch = path.match(/^\/api\/admin\/requests\/(leave|financial|offclock|permission)\/(\d+)\/attachments$/);
  if (adminAttachListMatch && method === "GET") return await listAdminRequestAttachments(db, adminAttachListMatch[1], Number(adminAttachListMatch[2]));

  if (path === "/api/admin/deadline-requests" && method === "GET") {
    const status = url.searchParams.get("status") || "pending";
    const month = url.searchParams.get("month");
    const employeeId = url.searchParams.get("employee_id");
    let sql = `SELECT tdr.*, e.name as employee_name, e.emp_code, t.name as task_name, t.project as project_display, t.date as task_date,
                      a.name as decided_by_name
               FROM task_deadline_requests tdr
               JOIN employees e ON e.id = tdr.employee_id
               JOIN tasks t ON t.id = tdr.task_id
               LEFT JOIN employees a ON a.id = tdr.decided_by
               WHERE tdr.status = ?`;
    const args = [status];
    if (month) { sql += " AND tdr.requested_at LIKE ?"; args.push(monthLikePattern(month)); }
    if (employeeId && employeeId !== "all") { sql += " AND tdr.employee_id = ?"; args.push(Number(employeeId)); }
    sql += " ORDER BY tdr.requested_at DESC";
    const res = await db.execute({ sql, args });
    return json({ requests: res.rows });
  }

  const decideDeadlineMatch = path.match(/^\/api\/admin\/deadline-requests\/(\d+)\/decide$/);
  if (decideDeadlineMatch && method === "POST") {
    if (!["approve", "reject"].includes(body.action)) return err("action must be approve or reject");
    const reqId = Number(decideDeadlineMatch[1]);
    const cur = await db.execute({ sql: "SELECT * FROM task_deadline_requests WHERE id = ?", args: [reqId] });
    const request = cur.rows[0];
    if (!request) return err("Request not found", 404);
    if (request.status !== "pending") return err("Request already decided", 409);

    let newDeadlineAt = null;
    if (body.action === "approve") {
      const missing = requireFields(body, ["deadline_date", "deadline_hour"]);
      if (missing) return err(`Missing field: ${missing}`);
      newDeadlineAt = cairoLocalToUtcString(body.deadline_date, body.deadline_hour);
      if (request.source === "resume_finished") {
        // Reopen the task as "paused" (not auto-started) — it then shows up
        // in the employee's own paused-tasks list and their existing RESUME
        // button inserts a fresh segment exactly like any other resume, so
        // the segment timeline and total-duration math need no new code.
        await db.execute({
          sql: "UPDATE tasks SET deadline_at = ?, deadline_set_by = ?, deadline_set_at = datetime('now'), end_time = NULL, duration = NULL, paused = 1, reopen_count = reopen_count + 1 WHERE id = ?",
          args: [newDeadlineAt, admin.id, request.task_id],
        });
      } else {
        await db.execute({
          sql: "UPDATE tasks SET deadline_at = ?, deadline_set_by = ?, deadline_set_at = datetime('now') WHERE id = ?",
          args: [newDeadlineAt, admin.id, request.task_id],
        });
      }
    }
    await db.execute({
      sql: "UPDATE task_deadline_requests SET status = ?, new_deadline_at = ?, decided_by = ?, decided_at = datetime('now') WHERE id = ?",
      args: [body.action === "approve" ? "approved" : "rejected", newDeadlineAt, admin.id, reqId],
    });
    const isResume = request.source === "resume_finished";
    await createNotification(
      db, request.employee_id, "request_decided",
      body.action === "approve"
        ? (isResume ? "تم قبول طلب استكمال التاسك — اتحدد ميعاد جديد وتقدر تكمل الشغل فيه" : "تم قبول طلب تمديد الميعاد")
        : (isResume ? "تم رفض طلب استكمال التاسك" : "تم رفض طلب تمديد الميعاد"),
      null, "task_deadline_request", reqId
    );
    return json({ ok: true });
  }

  if (path === "/api/admin/leave-requests" && method === "GET") {
    const status = url.searchParams.get("status") || "pending";
    const month = monthLikePattern(url.searchParams.get("month"));
    const orderBy = status === "pending" ? "lr.requested_at ASC" : "lr.decided_at DESC";
    const res = await db.execute({
      sql: `SELECT lr.*, e.name as employee_name, e.emp_code, a.name as decided_by_name,
                   (SELECT COUNT(*) FROM request_attachments ra WHERE ra.request_type='leave' AND ra.request_id=lr.id) as has_attachment
            FROM leave_requests lr
            JOIN employees e ON e.id = lr.employee_id
            LEFT JOIN employees a ON a.id = lr.decided_by
            WHERE lr.status = ? AND lr.date LIKE ? ORDER BY ${orderBy}`,
      args: [status, month],
    });
    return json({ requests: res.rows });
  }

  const leaveDecideMatch = path.match(/^\/api\/admin\/leave-requests\/(\d+)\/decide$/);
  if (leaveDecideMatch && method === "POST") {
    return await decideLeave(db, admin, Number(leaveDecideMatch[1]), body);
  }

  // ---------- unified approved/rejected history across all request types ----------
  if (path === "/api/admin/requests" && method === "GET") {
    return await adminAllRequests(db, url.searchParams.get("status") || "approved");
  }

  // ---------- financial requests ----------
  if (path === "/api/admin/financial-requests" && method === "GET") {
    return await adminListRequests(db, "financial_requests", url.searchParams.get("status") || "pending", url.searchParams.get("month"));
  }
  const finDecideMatch = path.match(/^\/api\/admin\/financial-requests\/(\d+)\/decide$/);
  if (finDecideMatch && method === "POST") {
    return await decideSimple(db, admin, "financial_requests", Number(finDecideMatch[1]), body);
  }

  // ---------- off-clock hour requests ----------
  if (path === "/api/admin/offclock-requests" && method === "GET") {
    return await adminListRequests(db, "offclock_requests", url.searchParams.get("status") || "pending", url.searchParams.get("month"));
  }
  const offDecideMatch = path.match(/^\/api\/admin\/offclock-requests\/(\d+)\/decide$/);
  if (offDecideMatch && method === "POST") {
    return await decideSimple(db, admin, "offclock_requests", Number(offDecideMatch[1]), body);
  }

  // ---------- permission / early-leave requests ----------
  if (path === "/api/admin/permission-requests" && method === "GET") {
    return await adminListRequests(db, "permission_requests", url.searchParams.get("status") || "pending", url.searchParams.get("month"));
  }
  const permDecideMatch = path.match(/^\/api\/admin\/permission-requests\/(\d+)\/decide$/);
  if (permDecideMatch && method === "POST") {
    return await decideSimple(db, admin, "permission_requests", Number(permDecideMatch[1]), body);
  }

  // ---------- official holidays ----------
  if (path === "/api/admin/official-holidays" && method === "GET") {
    return await officialHolidays(db, url.searchParams.get("month"));
  }
  if (path === "/api/admin/official-holidays" && method === "POST") {
    const missing = requireFields(body, ["date"]);
    if (missing) return err(`Missing field: ${missing}`);
    try {
      const res = await db.execute({
        sql: `INSERT INTO official_holidays (date, label, created_by) VALUES (?,?,?) RETURNING *`,
        args: [body.date, body.label || null, admin.id],
      });
      return json({ holiday: res.rows[0] }, 201);
    } catch (e) {
      return err("اليوم ده متسجل كإجازة رسمية بالفعل", 409);
    }
  }
  const holidayDeleteMatch = path.match(/^\/api\/admin\/official-holidays\/(\d+)$/);
  if (holidayDeleteMatch && method === "DELETE") {
    if (!pinOk(body)) return err("كود الأمان غلط", 403);
    await db.execute({ sql: "DELETE FROM official_holidays WHERE id = ?", args: [Number(holidayDeleteMatch[1])] });
    return json({ ok: true });
  }

  // ---------- per-employee salary config ----------
  // Basic profile fields only (name/phone/title/dept/birth_date) — salary,
  // leave balances, and admin role each have their OWN dedicated, more
  // careful edit paths elsewhere (salary_history, leave adjustments,
  // set-role) and are deliberately NOT touched here, so this can't ever
  // conflict with or bypass those.
  const editInfoMatch = path.match(/^\/api\/admin\/employees\/(\d+)\/edit-info$/);
  if (editInfoMatch && method === "POST") {
    if (!pinOk(body)) return err("كود الأمان غلط", 403);
    const empId = Number(editInfoMatch[1]);
    const cur = await db.execute({ sql: "SELECT * FROM employees WHERE id = ?", args: [empId] });
    const existing = cur.rows[0];
    if (!existing) return err("Employee not found", 404);

    const fields = [];
    const args = [];
    if (body.emp_code !== undefined) {
      const trimmedCode = String(body.emp_code).trim();
      if (!trimmedCode) return err("كود الموظف مينفعش يبقى فاضي");
      if (trimmedCode !== existing.emp_code) {
        const dupCheck = await db.execute({ sql: "SELECT id FROM employees WHERE emp_code = ? AND id != ?", args: [trimmedCode, empId] });
        if (dupCheck.rows.length) return err("كود الموظف ده مستخدم بالفعل عند موظف تاني — اختار كود مختلف", 409);
      }
      fields.push("emp_code = ?"); args.push(trimmedCode);
    }
    if (body.name !== undefined) {
      const trimmed = String(body.name).trim();
      if (!trimmed) return err("الاسم مينفعش يبقى فاضي");
      fields.push("name = ?"); args.push(trimmed);
    }
    if (body.phone !== undefined) { fields.push("phone = ?"); args.push(String(body.phone).trim() || null); }
    if (body.title !== undefined) { fields.push("title = ?"); args.push(String(body.title).trim() || null); }
    if (body.dept !== undefined) { fields.push("dept = ?"); args.push(String(body.dept).trim() || null); }
    if (body.birth_date !== undefined) { fields.push("birth_date = ?"); args.push(body.birth_date || null); }
    if (!fields.length) return err("مفيش بيانات للتحديث");

    args.push(empId);
    await db.execute({ sql: `UPDATE employees SET ${fields.join(", ")} WHERE id = ?`, args });

    // The employee's "first name" is copied into attendance/task/break rows
    // at the moment each one is created, purely for fast display — like
    // salary_history, those historical copies are intentionally left as
    // they were, not rewritten. Everywhere else (admin lists, reports,
    // notifications) reads the name live from this table, so it reflects
    // the change immediately with nothing further to update.
    const updatedRes = await db.execute({ sql: "SELECT * FROM employees WHERE id = ?", args: [empId] });
    const salaryMap = await getCurrentSalaryMap(db, [empId]);
    return json({ employee: adminEmployeeView(updatedRes.rows[0], salaryMap[empId]) });
  }

  const salaryMatch = path.match(/^\/api\/admin\/employees\/(\d+)\/salary$/);
  // ---------- salary history: scheduled raises/changes, one entry per
  // effective month. A future month just sits here until the calendar
  // reaches it — nothing needs to "activate" it, since every rate lookup
  // (adminEmployeeView, project cost reports, the employee's own payroll
  // calculation) always resolves live from this table for whatever month
  // it's actually asking about. ----------
  const dayDetailMatch = path.match(/^\/api\/admin\/employees\/(\d+)\/day-detail$/);
  if (dayDetailMatch && method === "GET") {
    const date = url.searchParams.get("date");
    if (!date) return err("date required");
    return await dayDetail(db, Number(dayDetailMatch[1]), date);
  }
  if (dayDetailMatch && method === "POST") {
    if (!pinOk(body)) return err("كود الأمان غلط", 403);
    const missing = requireFields(body, ["date", "edits"]);
    if (missing) return err(`Missing field: ${missing}`);
    return await applyDayEdits(db, admin, Number(dayDetailMatch[1]), body.date, body.edits, body.note);
  }
  if (path === "/api/admin/anomaly-ack" && method === "POST") {
    const missing = requireFields(body, ["employee_id", "date", "anomaly_type", "record_id"]);
    if (missing) return err(`Missing field: ${missing}`);
    await db.execute({
      sql: `INSERT INTO anomaly_acknowledgment (employee_id, date, anomaly_type, record_id, acknowledged_by, note)
            VALUES (?,?,?,?,?,?)
            ON CONFLICT(employee_id, date, anomaly_type, record_id) DO UPDATE SET acknowledged_by = excluded.acknowledged_by, acknowledged_at = datetime('now'), note = excluded.note`,
      args: [body.employee_id, body.date, body.anomaly_type, body.record_id, admin.id, body.note || null],
    });
    return json({ ok: true });
  }

  const salaryHistoryListMatch = path.match(/^\/api\/admin\/employees\/(\d+)\/salary-history$/);
  if (salaryHistoryListMatch && method === "GET") {
    const empId = Number(salaryHistoryListMatch[1]);
    const res = await db.execute({ sql: "SELECT * FROM salary_history WHERE employee_id = ? ORDER BY effective_month ASC", args: [empId] });
    const nowMonth = cairoDateStr().slice(0, 7);
    const rows = res.rows.map((r) => ({ ...r, status: r.effective_month > nowMonth ? "scheduled" : (r.effective_month === nowMonth ? "current" : "past") }));
    // Mark exactly one row "current": the latest one with effective_month <= now.
    let currentIdx = -1;
    rows.forEach((r, i) => { if (r.effective_month <= nowMonth) currentIdx = i; });
    rows.forEach((r, i) => { if (r.status !== "scheduled") r.status = i === currentIdx ? "current" : "past"; });
    return json({ history: rows });
  }
  if (salaryHistoryListMatch && method === "POST") {
    if (!pinOk(body)) return err("كود الأمان غلط", 403);
    const empId = Number(salaryHistoryListMatch[1]);
    const missing = requireFields(body, ["effective_month", "monthly_salary"]);
    if (missing) return err(`Missing field: ${missing}`);
    if (!/^\d{4}-\d{2}$/.test(body.effective_month)) return err("الشهر لازم يكون بصيغة YYYY-MM");
    const empRes = await db.execute({ sql: "SELECT * FROM employees WHERE id = ?", args: [empId] });
    const emp = empRes.rows[0];
    if (!emp) return err("Employee not found", 404);
    const workDays = body.work_days_per_month !== undefined ? Number(body.work_days_per_month) : Number(emp.work_days_per_month);
    const dayHours = body.daily_work_hours !== undefined ? Number(body.daily_work_hours) : Number(emp.daily_work_hours);
    const salary = Number(body.monthly_salary);
    if (!(salary >= 0)) return err("الراتب لازم يكون رقم موجب أو صفر");
    await db.execute({
      sql: `INSERT INTO salary_history (employee_id, effective_month, monthly_salary, work_days_per_month, daily_work_hours, created_by)
            VALUES (?,?,?,?,?,?)
            ON CONFLICT(employee_id, effective_month) DO UPDATE SET monthly_salary = excluded.monthly_salary, work_days_per_month = excluded.work_days_per_month, daily_work_hours = excluded.daily_work_hours, created_by = excluded.created_by`,
      args: [empId, body.effective_month, salary, workDays, dayHours, admin.id],
    });
    const res = await db.execute({ sql: "SELECT * FROM salary_history WHERE employee_id = ? AND effective_month = ?", args: [empId, body.effective_month] });
    const nowMonthForNotif = cairoDateStr().slice(0, 7);
    await createNotification(
      db, empId, "salary_change",
      body.effective_month <= nowMonthForNotif ? "تم تعديل الراتب" : "راتب جديد مجدول",
      "من شهر " + body.effective_month + "، الراتب هيبقى " + salary + " EGP",
      "salary_history", res.rows[0].id
    );
    return json({ entry: res.rows[0] }, 201);
  }
  const salaryHistoryEditMatch = path.match(/^\/api\/admin\/salary-history\/(\d+)$/);
  if (salaryHistoryEditMatch && method === "PATCH") {
    if (!pinOk(body)) return err("كود الأمان غلط", 403);
    const histId = Number(salaryHistoryEditMatch[1]);
    const cur = await db.execute({ sql: "SELECT * FROM salary_history WHERE id = ?", args: [histId] });
    const entry = cur.rows[0];
    if (!entry) return err("Entry not found", 404);
    const newMonth = body.effective_month !== undefined ? body.effective_month : entry.effective_month;
    if (!/^\d{4}-\d{2}$/.test(newMonth)) return err("الشهر لازم يكون بصيغة YYYY-MM");
    if (newMonth !== entry.effective_month) {
      const clash = await db.execute({ sql: "SELECT id FROM salary_history WHERE employee_id = ? AND effective_month = ? AND id != ?", args: [entry.employee_id, newMonth, histId] });
      if (clash.rows[0]) return err("فيه قيمة متسجلة بالفعل للشهر ده — احذفها الأول أو اختار شهر تاني", 409);
    }
    const salary = body.monthly_salary !== undefined ? Number(body.monthly_salary) : Number(entry.monthly_salary);
    const workDays = body.work_days_per_month !== undefined ? Number(body.work_days_per_month) : Number(entry.work_days_per_month);
    const dayHours = body.daily_work_hours !== undefined ? Number(body.daily_work_hours) : Number(entry.daily_work_hours);
    if (!(salary >= 0)) return err("الراتب لازم يكون رقم موجب أو صفر");
    await db.execute({
      sql: "UPDATE salary_history SET effective_month = ?, monthly_salary = ?, work_days_per_month = ?, daily_work_hours = ? WHERE id = ?",
      args: [newMonth, salary, workDays, dayHours, histId],
    });
    return json({ ok: true });
  }
  if (salaryHistoryEditMatch && method === "DELETE") {
    if (!pinOk(body)) return err("كود الأمان غلط", 403);
    const histId = Number(salaryHistoryEditMatch[1]);
    const cur = await db.execute({ sql: "SELECT * FROM salary_history WHERE id = ?", args: [histId] });
    const entry = cur.rows[0];
    if (!entry) return err("Entry not found", 404);
    const countRes = await db.execute({ sql: "SELECT COUNT(*) as c FROM salary_history WHERE employee_id = ?", args: [entry.employee_id] });
    if (Number(countRes.rows[0].c) <= 1) return err("مينفعش تمسح آخر سجل راتب للموظف — لازم يفضل سجل واحد على الأقل", 409);
    await db.execute({ sql: "DELETE FROM salary_history WHERE id = ?", args: [histId] });
    return json({ ok: true });
  }

  if (salaryMatch && method === "POST") {
    const empId = Number(salaryMatch[1]);
    const fields = [];
    const args = [];
    if (body.monthly_salary !== undefined) { fields.push("monthly_salary = ?"); args.push(Number(body.monthly_salary) || 0); }
    if (body.work_days_per_month !== undefined) { fields.push("work_days_per_month = ?"); args.push(Number(body.work_days_per_month) || 0); }
    if (body.daily_work_hours !== undefined) { fields.push("daily_work_hours = ?"); args.push(Number(body.daily_work_hours) || 8); }
    if (body.birth_date !== undefined) { fields.push("birth_date = ?"); args.push(body.birth_date || null); }
    if (body.casual_extra_used !== undefined) { fields.push("casual_extra_used = ?"); args.push(Number(body.casual_extra_used) || 0); }
    if (body.annual_extra_used !== undefined) { fields.push("annual_extra_used = ?"); args.push(Number(body.annual_extra_used) || 0); }
    if (body.sick_balance !== undefined) { fields.push("sick_balance = ?"); args.push(Number(body.sick_balance) || 0); }
    if (!fields.length) return err("مفيش بيانات للتحديث");
    args.push(empId);
    await db.execute({ sql: `UPDATE employees SET ${fields.join(", ")} WHERE id = ?`, args });
    // If salary/work-hours actually changed, record it in salary_history for
    // THIS calendar month, so labor cost for work done from now on uses this
    // rate, while everything already worked keeps costing at whatever rate
    // was on record for its own month.
    const salaryTouched = body.monthly_salary !== undefined || body.work_days_per_month !== undefined || body.daily_work_hours !== undefined;
    if (salaryTouched) {
      const updated = await db.execute({ sql: "SELECT * FROM employees WHERE id = ?", args: [empId] });
      const e = updated.rows[0];
      const nowMonth = cairoDateStr().slice(0, 7);
      await db.execute({
        sql: `INSERT INTO salary_history (employee_id, effective_month, monthly_salary, work_days_per_month, daily_work_hours, created_by)
              VALUES (?,?,?,?,?,?)
              ON CONFLICT(employee_id, effective_month) DO UPDATE SET monthly_salary = excluded.monthly_salary, work_days_per_month = excluded.work_days_per_month, daily_work_hours = excluded.daily_work_hours, created_by = excluded.created_by`,
        args: [empId, nowMonth, e.monthly_salary, e.work_days_per_month, e.daily_work_hours, admin.id],
      });
    }
    const res = await db.execute({ sql: "SELECT * FROM employees WHERE id = ?", args: [empId] });
    const salaryMap2 = await getCurrentSalaryMap(db, [empId]);
    return json({ employee: adminEmployeeView(res.rows[0], salaryMap2[empId]) });
  }

  // ---------- penalties (جزاءات) ----------
  if (path === "/api/admin/penalties" && method === "POST") {
    const missing = requireFields(body, ["employee_id", "days", "date"]);
    if (missing) return err(`Missing field: ${missing}`);
    const days = Number(body.days);
    if (!(days > 0)) return err("عدد الأيام لازم يكون رقم موجب");
    const empRes = await db.execute({ sql: "SELECT * FROM employees WHERE id = ?", args: [body.employee_id] });
    const emp = empRes.rows[0];
    if (!emp) return err("Employee not found", 404);
    const currentSalary = (await getCurrentSalaryMap(db, [body.employee_id]))[body.employee_id];
    const amountEGP = days * 8 * hourlyRate(currentSalary || emp);
    const res = await db.execute({
      sql: `INSERT INTO penalties (employee_id, amount_egp, days, reason, date, created_by) VALUES (?,?,?,?,?,?) RETURNING *`,
      args: [body.employee_id, amountEGP, days, body.reason || null, body.date, admin.id],
    });
    await createNotification(db, body.employee_id, "penalty", "اتسجّل جزاء", body.reason || null, "penalty", res.rows[0].id);
    return json({ penalty: res.rows[0] }, 201);
  }
  if (path === "/api/admin/penalties" && method === "GET") {
    const employeeId = url.searchParams.get("employee_id");
    const month = monthLikePattern(url.searchParams.get("month"));
    let sql = `SELECT p.*, e.name as employee_name, e.emp_code, c.name as created_by_name, d.name as deleted_by_name FROM penalties p
               JOIN employees e ON e.id = p.employee_id
               LEFT JOIN employees c ON c.id = p.created_by
               LEFT JOIN employees d ON d.id = p.deleted_by
               WHERE p.date LIKE ?`;
    const args = [month];
    if (employeeId) { sql += " AND p.employee_id = ?"; args.push(Number(employeeId)); }
    sql += " ORDER BY p.date DESC";
    const res = await db.execute({ sql, args });
    return json({ penalties: res.rows });
  }
  const penaltyDeleteMatch = path.match(/^\/api\/admin\/penalties\/(\d+)\/delete$/);
  if (penaltyDeleteMatch && method === "POST") {
    if (!pinOk(body)) return err("كود الأمان غلط", 403);
    const pid = Number(penaltyDeleteMatch[1]);
    const res = await db.execute({ sql: "SELECT * FROM penalties WHERE id = ?", args: [pid] });
    if (!res.rows[0]) return err("Penalty not found", 404);
    if (res.rows[0].deleted_at) return err("الجزاء ده اتحذف بالفعل", 409);
    await db.execute({
      sql: "UPDATE penalties SET deleted_at = datetime('now'), deleted_by = ? WHERE id = ?",
      args: [admin.id, pid],
    });
    return json({ ok: true });
  }

  // ---------- bonuses (مكافآت) — same pattern as penalties, but entered in
  // EGP directly (not days) and ADDS to the final salary instead of subtracting ----------
  if (path === "/api/admin/bonuses" && method === "POST") {
    const missing = requireFields(body, ["employee_id", "amount_egp", "date"]);
    if (missing) return err(`Missing field: ${missing}`);
    const amount = Number(body.amount_egp);
    if (!(amount > 0)) return err("قيمة المكافأة لازم تكون رقم موجب");
    const empRes = await db.execute({ sql: "SELECT * FROM employees WHERE id = ?", args: [body.employee_id] });
    const emp = empRes.rows[0];
    if (!emp) return err("Employee not found", 404);
    const res = await db.execute({
      sql: `INSERT INTO bonuses (employee_id, amount_egp, reason, date, created_by) VALUES (?,?,?,?,?) RETURNING *`,
      args: [body.employee_id, amount, body.reason || null, body.date, admin.id],
    });
    await createNotification(db, body.employee_id, "bonus", "اتسجّلت مكافأة", amount + " EGP" + (body.reason ? " — " + body.reason : ""), "bonus", res.rows[0].id);
    return json({ bonus: res.rows[0] }, 201);
  }
  if (path === "/api/admin/bonuses" && method === "GET") {
    const employeeId = url.searchParams.get("employee_id");
    const month = monthLikePattern(url.searchParams.get("month"));
    let sql = `SELECT b.*, e.name as employee_name, e.emp_code, c.name as created_by_name, d.name as deleted_by_name FROM bonuses b
               JOIN employees e ON e.id = b.employee_id
               LEFT JOIN employees c ON c.id = b.created_by
               LEFT JOIN employees d ON d.id = b.deleted_by
               WHERE b.date LIKE ?`;
    const args = [month];
    if (employeeId) { sql += " AND b.employee_id = ?"; args.push(Number(employeeId)); }
    sql += " ORDER BY b.date DESC";
    const res = await db.execute({ sql, args });
    return json({ bonuses: res.rows });
  }
  const bonusDeleteMatch = path.match(/^\/api\/admin\/bonuses\/(\d+)\/delete$/);
  if (bonusDeleteMatch && method === "POST") {
    if (!pinOk(body)) return err("كود الأمان غلط", 403);
    const bid = Number(bonusDeleteMatch[1]);
    const res = await db.execute({ sql: "SELECT * FROM bonuses WHERE id = ?", args: [bid] });
    if (!res.rows[0]) return err("Bonus not found", 404);
    if (res.rows[0].deleted_at) return err("المكافأة دي اتحذفت بالفعل", 409);
    await db.execute({
      sql: "UPDATE bonuses SET deleted_at = datetime('now'), deleted_by = ? WHERE id = ?",
      args: [admin.id, bid],
    });
    return json({ ok: true });
  }
  const bonusEditMatch = path.match(/^\/api\/admin\/bonuses\/(\d+)$/);
  if (bonusEditMatch && method === "PATCH") {
    if (!pinOk(body)) return err("كود الأمان غلط", 403);
    const bid = Number(bonusEditMatch[1]);
    const cur = await db.execute({ sql: "SELECT * FROM bonuses WHERE id = ?", args: [bid] });
    if (!cur.rows[0]) return err("Bonus not found", 404);
    if (cur.rows[0].deleted_at) return err("المكافأة دي اتحذفت بالفعل", 409);
    const amount = body.amount_egp !== undefined ? Number(body.amount_egp) : Number(cur.rows[0].amount_egp);
    if (!(amount > 0)) return err("قيمة المكافأة لازم تكون رقم موجب");
    const date = body.date || cur.rows[0].date;
    const reason = body.reason !== undefined ? body.reason : cur.rows[0].reason;
    await db.execute({
      sql: "UPDATE bonuses SET amount_egp = ?, date = ?, reason = ? WHERE id = ?",
      args: [amount, date, reason, bid],
    });
    const updated = await db.execute({ sql: "SELECT * FROM bonuses WHERE id = ?", args: [bid] });
    return json({ bonus: updated.rows[0] });
  }

  // ---------- late arrivals (تأخير) — admin reviews each: excuse or penalize ----------
  if (path === "/api/admin/late-arrivals" && method === "GET") {
    const employeeId = url.searchParams.get("employee_id");
    const status = url.searchParams.get("status"); // optional filter
    const month = monthLikePattern(url.searchParams.get("month"));
    let sql = `SELECT la.*, e.name as employee_name, e.emp_code, a.name as decided_by_name FROM late_arrivals la
               JOIN employees e ON e.id = la.employee_id
               LEFT JOIN employees a ON a.id = la.decided_by
               WHERE la.date LIKE ?`;
    const args = [month];
    if (employeeId) { sql += " AND la.employee_id = ?"; args.push(Number(employeeId)); }
    if (status) { sql += " AND la.status = ?"; args.push(status); }
    sql += " ORDER BY la.date DESC";
    const res = await db.execute({ sql, args });
    return json({ late_arrivals: res.rows });
  }
  const lateExcuseMatch = path.match(/^\/api\/admin\/late-arrivals\/(\d+)\/excuse$/);
  if (lateExcuseMatch && method === "POST") {
    if (!pinOk(body)) return err("كود الأمان غلط", 403);
    const laId = Number(lateExcuseMatch[1]);
    const cur = await db.execute({ sql: "SELECT * FROM late_arrivals WHERE id = ?", args: [laId] });
    if (!cur.rows[0]) return err("Late arrival record not found", 404);
    if (cur.rows[0].status !== "pending") return err("القرار اتاخد بالفعل على التأخيرة دي", 409);
    await db.execute({
      sql: "UPDATE late_arrivals SET status = 'excused', decided_by = ?, decided_at = datetime('now') WHERE id = ?",
      args: [admin.id, laId],
    });
    await createNotification(db, cur.rows[0].employee_id, "late_arrival_decided", "اتسمح لك في التأخير", "تأخيرة يوم " + cur.rows[0].date + " اتسمح فيها من غير خصم", "attendance", laId);
    return json({ ok: true });
  }
  const latePenalizeMatch = path.match(/^\/api\/admin\/late-arrivals\/(\d+)\/penalize$/);
  if (latePenalizeMatch && method === "POST") {
    if (!pinOk(body)) return err("كود الأمان غلط", 403);
    const laId = Number(latePenalizeMatch[1]);
    const cur = await db.execute({ sql: "SELECT * FROM late_arrivals WHERE id = ?", args: [laId] });
    const la = cur.rows[0];
    if (!la) return err("Late arrival record not found", 404);
    if (la.status !== "pending") return err("القرار اتاخد بالفعل على التأخيرة دي", 409);
    const days = Number(body.days);
    if (!(days > 0)) return err("عدد الأيام/الساعات لازم يكون رقم موجب");
    const empRes = await db.execute({ sql: "SELECT * FROM employees WHERE id = ?", args: [la.employee_id] });
    const emp = empRes.rows[0];
    const currentSalary2 = (await getCurrentSalaryMap(db, [la.employee_id]))[la.employee_id];
    const amountEGP = days * 8 * hourlyRate(currentSalary2 || emp);
    const penRes = await db.execute({
      sql: `INSERT INTO penalties (employee_id, amount_egp, days, reason, date, created_by) VALUES (?,?,?,?,?,?) RETURNING *`,
      args: [la.employee_id, amountEGP, days, "تأخير — وصل الساعة " + la.arrival_time, la.date, admin.id],
    });
    await db.execute({
      sql: "UPDATE late_arrivals SET status = 'penalized', penalty_id = ?, decided_by = ?, decided_at = datetime('now') WHERE id = ?",
      args: [penRes.rows[0].id, admin.id, laId],
    });
    await createNotification(db, la.employee_id, "late_arrival_decided", "اتخصم عليك بسبب التأخير", "تأخيرة يوم " + la.date + " — خصم " + amountEGP.toFixed(2) + " EGP", "attendance", laId);
    return json({ ok: true, penalty: penRes.rows[0] });
  }
  const lateEditMatch = path.match(/^\/api\/admin\/late-arrivals\/(\d+)\/reset$/);
  if (lateEditMatch && method === "POST") {
    if (!pinOk(body)) return err("كود الأمان غلط", 403);
    const laId = Number(lateEditMatch[1]);
    const cur = await db.execute({ sql: "SELECT * FROM late_arrivals WHERE id = ?", args: [laId] });
    const la = cur.rows[0];
    if (!la) return err("Late arrival record not found", 404);
    if (la.status === "pending") return err("التأخيرة دي أصلاً معلقة، مفيش قرار نلغيه", 409);
    if (la.penalty_id) {
      await db.execute({
        sql: "UPDATE penalties SET deleted_at = datetime('now'), deleted_by = ? WHERE id = ?",
        args: [admin.id, la.penalty_id],
      });
    }
    await db.execute({
      sql: "UPDATE late_arrivals SET status = 'pending', penalty_id = NULL, decided_by = NULL, decided_at = NULL WHERE id = ?",
      args: [laId],
    });
    return json({ ok: true });
  }

  // ---------- holiday work (شغل في إجازة) — admin decides: normal day (x1) or double (x2) ----------
  // A request is opened automatically when someone signs in on a weekly-off
  // day or official holiday (from Nov 2026). Until decided it counts x1.
  if (path === "/api/admin/holiday-work-requests" && method === "GET") {
    await ensureHolidayWorkRequests(db);
    const employeeId = url.searchParams.get("employee_id");
    const status = url.searchParams.get("status"); // pending | decided
    const month = monthLikePattern(url.searchParams.get("month"));
    let sql = `SELECT hw.*, e.name as employee_name, e.emp_code, a.name as decided_by_name FROM holiday_work_requests hw
               JOIN employees e ON e.id = hw.employee_id
               LEFT JOIN employees a ON a.id = hw.decided_by
               WHERE hw.date LIKE ?`;
    const args = [month];
    if (employeeId) { sql += " AND hw.employee_id = ?"; args.push(Number(employeeId)); }
    if (status) { sql += " AND hw.status = ?"; args.push(status); }
    sql += " ORDER BY hw.date DESC, hw.id DESC";
    const res = await db.execute({ sql, args });
    // Hours actually worked that day (sign-in→sign-out pairs), so the admin
    // sees what the decision is worth before choosing.
    // One attendance query for the whole list (not one per row) to keep the
    // request count flat no matter how many rows there are.
    const secsByKey = {};
    if (res.rows.length) {
      const dates = res.rows.map((r) => r.date).sort();
      const empIds = [...new Set(res.rows.map((r) => Number(r.employee_id)))];
      const att = await db.execute({
        sql: `SELECT employee_id, date, action, created_at FROM attendance
              WHERE employee_id IN (${empIds.map(() => "?").join(",")}) AND date BETWEEN ? AND ?
              ORDER BY employee_id ASC, created_at ASC`,
        args: [...empIds, dates[0], dates[dates.length - 1]],
      });
      const pendingByEmp = {};
      for (const e of att.rows) {
        if (e.action === "sign_in") pendingByEmp[e.employee_id] = e;
        else if (e.action === "sign_out" && pendingByEmp[e.employee_id]) {
          const p = pendingByEmp[e.employee_id];
          const d = (new Date(e.created_at + "Z").getTime() - new Date(p.created_at + "Z").getTime()) / 1000;
          if (d > 0) {
            const key = p.employee_id + "|" + p.date; // attributed to the sign-in date, same as the report
            secsByKey[key] = (secsByKey[key] || 0) + Math.floor(d);
          }
          pendingByEmp[e.employee_id] = null;
        }
      }
    }
    const rows = res.rows.map((r) => ({ ...r, worked_seconds: secsByKey[r.employee_id + "|" + r.date] || 0 }));
    return json({ holiday_work_requests: rows });
  }
  const holidayWorkDecideMatch = path.match(/^\/api\/admin\/holiday-work-requests\/(\d+)\/decide$/);
  if (holidayWorkDecideMatch && method === "POST") {
    if (!pinOk(body)) return err("كود الأمان غلط", 403);
    const hwId = Number(holidayWorkDecideMatch[1]);
    const decision = body.decision;
    if (decision !== "normal" && decision !== "double") return err("القرار لازم يكون يوم عادي أو يوم بيومين");
    const cur = await db.execute({ sql: "SELECT * FROM holiday_work_requests WHERE id = ?", args: [hwId] });
    const hw = cur.rows[0];
    if (!hw) return err("Request not found", 404);
    await db.execute({
      sql: "UPDATE holiday_work_requests SET status = 'decided', decision = ?, decided_by = ?, decided_at = datetime('now') WHERE id = ?",
      args: [decision, admin.id, hwId],
    });
    await createNotification(
      db, hw.employee_id, "holiday_work_decided",
      decision === "double" ? "يوم " + hw.date + " اتحسب بيومين" : "يوم " + hw.date + " اتحسب يوم عادي",
      decision === "double" ? "الإدارة حسبت شغلك في يوم الإجازة ده ×2" : "الإدارة حسبت شغلك في يوم الإجازة ده يوم عادي ×1",
      "holiday_work_request", hwId
    );
    return json({ ok: true });
  }

  // ---------- notices (لفت نظر) — same idea as penalties, informational only ----------
  if (path === "/api/admin/notices" && method === "POST") {
    const missing = requireFields(body, ["employee_id", "date"]);
    if (missing) return err(`Missing field: ${missing}`);
    const res = await db.execute({
      sql: `INSERT INTO notices (employee_id, reason, date, created_by) VALUES (?,?,?,?) RETURNING *`,
      args: [body.employee_id, body.reason || null, body.date, admin.id],
    });
    await createNotification(db, body.employee_id, "notice", "اتسجّل لفت نظر", body.reason || null, "notice", res.rows[0].id);
    return json({ notice: res.rows[0] }, 201);
  }
  if (path === "/api/admin/notices" && method === "GET") {
    const employeeId = url.searchParams.get("employee_id");
    const month = monthLikePattern(url.searchParams.get("month"));
    let sql = `SELECT n.*, e.name as employee_name, e.emp_code, c.name as created_by_name, d.name as deleted_by_name FROM notices n
               JOIN employees e ON e.id = n.employee_id
               LEFT JOIN employees c ON c.id = n.created_by
               LEFT JOIN employees d ON d.id = n.deleted_by
               WHERE n.date LIKE ?`;
    const args = [month];
    if (employeeId) { sql += " AND n.employee_id = ?"; args.push(Number(employeeId)); }
    sql += " ORDER BY n.date DESC";
    const res = await db.execute({ sql, args });
    return json({ notices: res.rows });
  }
  const noticeDeleteMatch = path.match(/^\/api\/admin\/notices\/(\d+)\/delete$/);
  if (noticeDeleteMatch && method === "POST") {
    if (!pinOk(body)) return err("كود الأمان غلط", 403);
    const nid = Number(noticeDeleteMatch[1]);
    const res = await db.execute({ sql: "SELECT * FROM notices WHERE id = ?", args: [nid] });
    if (!res.rows[0]) return err("Notice not found", 404);
    if (res.rows[0].deleted_at) return err("لفت النظر ده اتحذف بالفعل", 409);
    await db.execute({
      sql: "UPDATE notices SET deleted_at = datetime('now'), deleted_by = ? WHERE id = ?",
      args: [admin.id, nid],
    });
    return json({ ok: true });
  }

  // ---------- shared projects list (admin manages, everyone can read via /api/projects) ----------
  if (path === "/api/admin/projects" && method === "POST") {
    if (!pinOk(body)) return err("كود الأمان غلط", 403);
    const missing = requireFields(body, ["code", "name", "category", "type"]);
    if (missing) return err(`Missing field: ${missing}`);
    if (!["COM", "NON-COM"].includes(body.category)) return err("Category لازم يكون COM أو NON-COM");
    if (!["NEW", "SUB"].includes(body.type)) return err("Type لازم يكون NEW أو SUB");
    if (body.type === "SUB" && !body.sub_code) return err("لازم تدخل كود فرعي للـ SUB");
    const code = normalizeText(body.code);
    const name = normalizeText(body.name);
    const subCode = body.type === "SUB" ? normalizeText(body.sub_code) : null;
    const fullName = buildFullName(code, name, body.category, body.type, subCode);
    try {
      const res = await db.execute({
        sql: `INSERT INTO projects (code, name, category, type, sub_code, simple_label, overtime_enabled, full_name, created_by)
              VALUES (?,?,?,?,?,?,?,?,?) RETURNING *`,
        args: [code, name, body.category, body.type, subCode, autoSimpleLabel(body.category, body.type), body.overtime_enabled ? 1 : 0, fullName, admin.id],
      });
      return json({ project: res.rows[0] }, 201);
    } catch (e) {
      return err("المشروع ده متسجل قبل كده بنفس الكود والاسم والتصنيف", 409);
    }
  }
  if (path === "/api/admin/projects" && method === "GET") {
    const res = await db.execute("SELECT * FROM projects ORDER BY code ASC, name COLLATE NOCASE ASC, category ASC, type ASC");
    return json({ projects: res.rows });
  }

  // ---------- edit an existing project variant (any field, incl. the overtime checkbox) ----------
  const projectEditMatch = path.match(/^\/api\/admin\/projects\/(\d+)$/);
  if (projectEditMatch && method === "PATCH") {
    if (!pinOk(body)) return err("كود الأمان غلط", 403);
    const pid = Number(projectEditMatch[1]);
    const cur = await db.execute({ sql: "SELECT * FROM projects WHERE id = ?", args: [pid] });
    const proj = cur.rows[0];
    if (!proj) return err("Project not found", 404);

    const code = body.code !== undefined ? normalizeText(body.code) : proj.code;
    const name = body.name !== undefined ? normalizeText(body.name) : proj.name;
    const category = body.category !== undefined ? body.category : proj.category;
    const type = body.type !== undefined ? body.type : proj.type;
    if (!["COM", "NON-COM"].includes(category)) return err("Category لازم يكون COM أو NON-COM");
    if (!["NEW", "SUB"].includes(type)) return err("Type لازم يكون NEW أو SUB");
    const subCode = type === "SUB" ? normalizeText(body.sub_code !== undefined ? body.sub_code : proj.sub_code) : null;
    if (type === "SUB" && !subCode) return err("لازم تدخل كود فرعي للـ SUB");
    const simpleLabel = autoSimpleLabel(category, type);
    const overtimeEnabled = body.overtime_enabled !== undefined ? (body.overtime_enabled ? 1 : 0) : proj.overtime_enabled;
    const fullName = buildFullName(code, name, category, type, subCode);

    try {
      await db.execute({
        sql: `UPDATE projects SET code=?, name=?, category=?, type=?, sub_code=?, simple_label=?, overtime_enabled=?, full_name=? WHERE id=?`,
        args: [code, name, category, type, subCode, simpleLabel, overtimeEnabled, fullName, pid],
      });
      const updated = await db.execute({ sql: "SELECT * FROM projects WHERE id = ?", args: [pid] });
      return json({ project: updated.rows[0] });
    } catch (e) {
      return err("في مشروع تاني متسجل بنفس الكود والاسم والتصنيف", 409);
    }
  }

  // ---------- pause: stop offering to employees, keep all history, reversible ----------
  const projectPauseMatch = path.match(/^\/api\/admin\/projects\/(\d+)\/pause$/);
  if (projectPauseMatch && method === "POST") {
    if (!pinOk(body)) return err("كود الأمان غلط", 403);
    await db.execute({ sql: "UPDATE projects SET active = 0 WHERE id = ?", args: [Number(projectPauseMatch[1])] });
    return json({ ok: true });
  }
  const projectReactivateMatch = path.match(/^\/api\/admin\/projects\/(\d+)\/reactivate$/);
  if (projectReactivateMatch && method === "POST") {
    if (!pinOk(body)) return err("كود الأمان غلط", 403);
    await db.execute({ sql: "UPDATE projects SET active = 1 WHERE id = ?", args: [Number(projectReactivateMatch[1])] });
    return json({ ok: true });
  }
  const projectDeliveredMatch = path.match(/^\/api\/admin\/projects\/(\d+)\/deliver$/);
  if (projectDeliveredMatch && method === "POST") {
    if (!pinOk(body)) return err("كود الأمان غلط", 403);
    await db.execute({ sql: "UPDATE projects SET delivered_at = datetime('now'), delivered_by = ? WHERE id = ?", args: [admin.id, Number(projectDeliveredMatch[1])] });
    return json({ ok: true });
  }
  const projectUndoDeliveredMatch = path.match(/^\/api\/admin\/projects\/(\d+)\/undo-deliver$/);
  if (projectUndoDeliveredMatch && method === "POST") {
    if (!pinOk(body)) return err("كود الأمان غلط", 403);
    await db.execute({ sql: "UPDATE projects SET delivered_at = NULL, delivered_by = NULL WHERE id = ?", args: [Number(projectUndoDeliveredMatch[1])] });
    return json({ ok: true });
  }

  // ---------- permanent delete: irreversible, blocked if any task references it ----------
  const projectDeleteMatch = path.match(/^\/api\/admin\/projects\/(\d+)$/);
  if (projectDeleteMatch && method === "DELETE") {
    if (!pinOk(body)) return err("كود الأمان غلط", 403);
    const pid = Number(projectDeleteMatch[1]);
    const taskCount = await db.execute({ sql: "SELECT COUNT(*) as c FROM tasks WHERE project_id = ?", args: [pid] });
    if (Number(taskCount.rows[0].c) > 0) {
      return err("المشروع ده عليه تاسكات مسجلة — استخدم 'إيقاف' بدل الحذف النهائي عشان التاريخ يفضل موجود", 409);
    }
    await db.execute({ sql: "DELETE FROM projects WHERE id = ?", args: [pid] });
    return json({ ok: true });
  }

  const reportMatch = path === "/api/admin/report";
  if (reportMatch && method === "GET") {
    const employeeId = url.searchParams.get("employee_id");
    const month = url.searchParams.get("month");
    if (!employeeId) return err("employee_id required");
    return await monthlyReport(db, Number(employeeId), month);
  }

  if (path === "/api/admin/projects-report" && method === "GET") {
    return await projectsReport(db, url.searchParams.get("month"));
  }

  // ---------- clients registry (client_code = first 2 digits of project codes) ----------
  if (path === "/api/admin/clients" && method === "GET") {
    const res = await db.execute("SELECT * FROM clients ORDER BY client_code ASC");
    return json({ clients: res.rows });
  }
  if (path === "/api/admin/clients/check-code" && method === "GET") {
    const code = String(url.searchParams.get("code") || "").trim();
    if (!/^\d{2}$/.test(code)) return json({ exists: false });
    const res = await db.execute({ sql: "SELECT * FROM clients WHERE client_code = ?", args: [code] });
    return json({ exists: !!res.rows[0], client: res.rows[0] || null });
  }
  if (path === "/api/admin/client-types" && method === "GET") {
    const builtIn = ["Designer", "Developer", "Marketing Agency"];
    const res = await db.execute("SELECT DISTINCT client_type FROM clients WHERE client_type IS NOT NULL AND client_type != ''");
    const custom = res.rows.map((r) => r.client_type).filter((t) => !builtIn.includes(t));
    return json({ types: [...builtIn, ...custom] });
  }
  if (path === "/api/admin/client-governorates" && method === "GET") {
    const res = await db.execute("SELECT DISTINCT governorate FROM clients WHERE governorate IS NOT NULL AND governorate != '' ORDER BY governorate ASC");
    return json({ governorates: res.rows.map((r) => r.governorate) });
  }
  if (path === "/api/admin/client-cities" && method === "GET") {
    const res = await db.execute("SELECT DISTINCT city_area FROM clients WHERE city_area IS NOT NULL AND city_area != '' ORDER BY city_area ASC");
    return json({ cities: res.rows.map((r) => r.city_area) });
  }
  if (path === "/api/admin/clients" && method === "POST") {
    if (!pinOk(body)) return err("كود الأمان غلط", 403);
    const missing = requireFields(body, ["client_code", "client_name"]);
    if (missing) return err(`Missing field: ${missing}`);
    const code = String(body.client_code).trim();
    if (!/^\d{2}$/.test(code)) return err("كود الكلاينت لازم يكون رقمين بالظبط (مثال: 01)");
    // Same code can already exist (e.g. a project using it was added first)
    // — upsert instead of failing, so "whichever gets entered first,
    // client or project, doesn't matter" holds true.
    const existing = await db.execute({ sql: "SELECT id FROM clients WHERE client_code = ?", args: [code] });
    const fields = {
      client_name: body.client_name.trim(),
      client_type: body.client_type || null,
      entity_type: body.entity_type || null,
      address: body.address || null,
      governorate: body.governorate || null,
      city_area: body.city_area || null,
      instagram_url: body.instagram_url || null,
      facebook_url: body.facebook_url || null,
      website_url: body.website_url || null,
      phone: body.phone || null,
      contact_person_name: body.contact_person_name || null,
      contact_person_title: body.contact_person_title || null,
      rating: body.rating ? Number(body.rating) : null,
    };
    if (existing.rows[0]) {
      const setClauses = Object.keys(fields).map((k) => `${k} = ?`).join(", ");
      await db.execute({
        sql: `UPDATE clients SET ${setClauses}, updated_by = ?, updated_at = datetime('now') WHERE id = ?`,
        args: [...Object.values(fields), admin.id, existing.rows[0].id],
      });
      const updated = await db.execute({ sql: "SELECT * FROM clients WHERE id = ?", args: [existing.rows[0].id] });
      return json({ client: updated.rows[0] });
    }
    const res = await db.execute({
      sql: `INSERT INTO clients (client_code, client_name, client_type, entity_type, address, governorate, city_area, instagram_url, facebook_url, website_url, phone, contact_person_name, contact_person_title, rating, created_by)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) RETURNING *`,
      args: [code, fields.client_name, fields.client_type, fields.entity_type, fields.address, fields.governorate, fields.city_area, fields.instagram_url, fields.facebook_url, fields.website_url, fields.phone, fields.contact_person_name, fields.contact_person_title, fields.rating, admin.id],
    });
    return json({ client: res.rows[0] }, 201);
  }
  const clientEditMatch = path.match(/^\/api\/admin\/clients\/(\d+)$/);
  if (clientEditMatch && method === "PATCH") {
    if (!pinOk(body)) return err("كود الأمان غلط", 403);
    if (!body.client_name) return err("اكتب اسم العميل");
    const fields = {
      client_name: body.client_name.trim(),
      client_type: body.client_type || null,
      entity_type: body.entity_type || null,
      address: body.address || null,
      governorate: body.governorate || null,
      city_area: body.city_area || null,
      instagram_url: body.instagram_url || null,
      facebook_url: body.facebook_url || null,
      website_url: body.website_url || null,
      phone: body.phone || null,
      contact_person_name: body.contact_person_name || null,
      contact_person_title: body.contact_person_title || null,
      rating: body.rating ? Number(body.rating) : null,
    };
    const setClauses = Object.keys(fields).map((k) => `${k} = ?`).join(", ");
    await db.execute({
      sql: `UPDATE clients SET ${setClauses}, updated_by = ?, updated_at = datetime('now') WHERE id = ?`,
      args: [...Object.values(fields), admin.id, Number(clientEditMatch[1])],
    });
    return json({ ok: true });
  }
  if (clientEditMatch && method === "DELETE") {
    if (!pinOk(body)) return err("كود الأمان غلط", 403);
    await db.execute({ sql: "DELETE FROM clients WHERE id = ?", args: [Number(clientEditMatch[1])] });
    return json({ ok: true });
  }

  // ---------- project cost & profitability (admin-only, hidden from employees) ----------
  if (path === "/api/admin/project-costs" && method === "GET") {
    const res = await db.execute("SELECT * FROM project_costs ORDER BY project_code ASC, project_name COLLATE NOCASE ASC");
    return json({ costs: res.rows });
  }
  if (path === "/api/admin/project-costs" && method === "POST") {
    if (!pinOk(body)) return err("كود الأمان غلط", 403);
    const missing = requireFields(body, ["project_code", "project_name", "cost_egp"]);
    if (missing) return err(`Missing field: ${missing}`);
    const cost = Number(body.cost_egp);
    if (!(cost >= 0)) return err("تكلفة المشروع لازم تكون رقم موجب أو صفر");
    const projectType = body.project_type || ""; // '' = whole project, not type-specific
    await db.execute({
      sql: `INSERT INTO project_costs (project_code, project_name, project_type, cost_egp, details, updated_by, updated_at)
            VALUES (?,?,?,?,?,?,datetime('now'))
            ON CONFLICT(project_code, project_name, project_type) DO UPDATE SET cost_egp = excluded.cost_egp, details = excluded.details, updated_by = excluded.updated_by, updated_at = datetime('now')`,
      args: [body.project_code, body.project_name, projectType, cost, body.details || null, admin.id],
    });
    return json({ ok: true });
  }

  // ---------- project payment schedule (installments) ----------
  if (path === "/api/admin/project-payments" && method === "GET") {
    const code = url.searchParams.get("project_code");
    const name = url.searchParams.get("project_name");
    if (!code || !name) return err("project_code و project_name مطلوبين");
    const res = await db.execute({
      sql: "SELECT * FROM project_payments WHERE project_code = ? AND project_name = ? ORDER BY COALESCE(planned_date, date('now')) ASC, id ASC",
      args: [code, name],
    });
    return json({ payments: res.rows });
  }
  if (path === "/api/admin/project-payments" && method === "POST") {
    if (!pinOk(body)) return err("كود الأمان غلط", 403);
    const missing = requireFields(body, ["project_code", "project_name", "amount_egp"]);
    if (missing) return err(`Missing field: ${missing}`);
    const amount = Number(body.amount_egp);
    if (!(amount > 0)) return err("قيمة الدفعة لازم تكون رقم موجب");
    const res = await db.execute({
      sql: `INSERT INTO project_payments (project_code, project_name, amount_egp, planned_date, created_by) VALUES (?,?,?,?,?) RETURNING *`,
      args: [body.project_code, body.project_name, amount, body.planned_date || null, admin.id],
    });
    return json({ payment: res.rows[0] }, 201);
  }
  const payMarkPaidMatch = path.match(/^\/api\/admin\/project-payments\/(\d+)\/mark-paid$/);
  if (payMarkPaidMatch && method === "POST") {
    if (!pinOk(body)) return err("كود الأمان غلط", 403);
    const missing = requireFields(body, ["paid_date"]);
    if (missing) return err(`Missing field: ${missing}`);
    const pid = Number(payMarkPaidMatch[1]);
    const cur = await db.execute({ sql: "SELECT * FROM project_payments WHERE id = ?", args: [pid] });
    const payment = cur.rows[0];
    if (!payment) return err("Payment not found", 404);
    if (payment.paid) return err("الدفعة دي متسجلة كمدفوعة بالفعل", 409);
    const txRes = await db.execute({
      sql: `INSERT INTO company_transactions (type, amount_egp, date, description, project_code, project_name, created_by)
            VALUES ('income',?,?,?,?,?,?) RETURNING *`,
      args: [payment.amount_egp, body.paid_date, "دفعة مشروع " + payment.project_code + " - " + payment.project_name, payment.project_code, payment.project_name, admin.id],
    });
    await db.execute({
      sql: "UPDATE project_payments SET paid = 1, paid_date = ?, transaction_id = ? WHERE id = ?",
      args: [body.paid_date, txRes.rows[0].id, pid],
    });
    return json({ ok: true, transaction: txRes.rows[0] });
  }
  const payDeleteMatch = path.match(/^\/api\/admin\/project-payments\/(\d+)$/);
  if (payDeleteMatch && method === "DELETE") {
    if (!pinOk(body)) return err("كود الأمان غلط", 403);
    const pid = Number(payDeleteMatch[1]);
    const cur = await db.execute({ sql: "SELECT * FROM project_payments WHERE id = ?", args: [pid] });
    const payment = cur.rows[0];
    if (payment && payment.transaction_id) {
      await db.execute({ sql: "DELETE FROM company_transactions WHERE id = ?", args: [payment.transaction_id] });
    }
    await db.execute({ sql: "DELETE FROM project_payments WHERE id = ?", args: [pid] });
    return json({ ok: true });
  }

  if (path === "/api/admin/project-expenses" && method === "GET") {
    const code = url.searchParams.get("project_code");
    const name = url.searchParams.get("project_name");
    let sql = `SELECT pe.*, c.name as created_by_name FROM project_expenses pe
               LEFT JOIN employees c ON c.id = pe.created_by WHERE 1=1`;
    const args = [];
    if (code) { sql += " AND pe.project_code = ?"; args.push(code); }
    if (name) { sql += " AND pe.project_name = ?"; args.push(name); }
    sql += " ORDER BY pe.date DESC";
    const res = await db.execute({ sql, args });
    return json({ expenses: res.rows });
  }
  if (path === "/api/admin/project-expenses" && method === "POST") {
    if (!pinOk(body)) return err("كود الأمان غلط", 403);
    const missing = requireFields(body, ["project_code", "project_name", "amount_egp", "date"]);
    if (missing) return err(`Missing field: ${missing}`);
    const amount = Number(body.amount_egp);
    if (!(amount > 0)) return err("قيمة المصروف لازم تكون رقم موجب");
    const res = await db.execute({
      sql: `INSERT INTO project_expenses (project_code, project_name, project_type, amount_egp, description, date, created_by) VALUES (?,?,?,?,?,?,?) RETURNING *`,
      args: [body.project_code, body.project_name, body.project_type || "", amount, body.description || null, body.date, admin.id],
    });
    return json({ expense: res.rows[0] }, 201);
  }
  const projExpenseDeleteMatch = path.match(/^\/api\/admin\/project-expenses\/(\d+)$/);
  if (projExpenseDeleteMatch && method === "DELETE") {
    if (!pinOk(body)) return err("كود الأمان غلط", 403);
    await db.execute({ sql: "DELETE FROM project_expenses WHERE id = ?", args: [Number(projExpenseDeleteMatch[1])] });
    return json({ ok: true });
  }

  if (path === "/api/admin/project-cost-report" && method === "GET") {
    return await projectCostReport(db, url.searchParams.get("mode"), url.searchParams.get("month"));
  }
  if (path === "/api/admin/client-financial-report" && method === "GET") {
    return await clientFinancialReport(db, url.searchParams.get("client_code"), url.searchParams.get("month"));
  }

  // ---------- company income & expenses (profit/loss) ----------
  if (path === "/api/admin/company-transactions" && method === "GET") {
    const month = monthLikePattern(url.searchParams.get("month"));
    const res = await db.execute({
      sql: `SELECT ct.*, c.name as created_by_name FROM company_transactions ct
            LEFT JOIN employees c ON c.id = ct.created_by
            WHERE ct.date LIKE ? ORDER BY ct.date DESC, ct.id DESC`,
      args: [month],
    });
    return json({ transactions: res.rows });
  }
  if (path === "/api/admin/company-transactions" && method === "POST") {
    const missing = requireFields(body, ["type", "amount_egp", "date"]);
    if (missing) return err(`Missing field: ${missing}`);
    if (!["income", "expense"].includes(body.type)) return err("النوع لازم يكون income أو expense");
    const amount = Number(body.amount_egp);
    if (!(amount > 0)) return err("القيمة لازم تكون رقم موجب");
    const res = await db.execute({
      sql: `INSERT INTO company_transactions (type, amount_egp, date, description, project_code, project_name, created_by)
            VALUES (?,?,?,?,?,?,?) RETURNING *`,
      args: [body.type, amount, body.date, body.description || null,
             body.type === "income" ? (body.project_code || null) : null,
             body.type === "income" ? (body.project_name || null) : null,
             admin.id],
    });
    return json({ transaction: res.rows[0] }, 201);
  }
  const companyTxDeleteMatch = path.match(/^\/api\/admin\/company-transactions\/(\d+)$/);
  if (companyTxDeleteMatch && method === "DELETE") {
    if (!pinOk(body)) return err("كود الأمان غلط", 403);
    await db.execute({ sql: "DELETE FROM company_transactions WHERE id = ?", args: [Number(companyTxDeleteMatch[1])] });
    return json({ ok: true });
  }
  if (path === "/api/admin/profit-loss-report" && method === "GET") {
    return await profitLossReport(db, url.searchParams.get("month"));
  }

  // ---------- petty cash / عهدة — fully standalone, never affects company totals ----------
  if (path === "/api/admin/petty-cash" && method === "GET") {
    const monthParam = url.searchParams.get("month");
    let sql = `SELECT pc.*, c.name as created_by_name FROM petty_cash pc
               LEFT JOIN employees c ON c.id = pc.created_by WHERE 1=1`;
    const args = [];
    if (monthParam && monthParam !== "all") { sql += " AND pc.date LIKE ?"; args.push(monthLikePattern(monthParam)); }
    sql += " ORDER BY pc.date DESC, pc.id DESC";
    const res = await db.execute({ sql, args });
    const allRes = await db.execute("SELECT type, amount_egp FROM petty_cash");
    let balance = 0;
    for (const r of allRes.rows) balance += (r.type === "fund" ? Number(r.amount_egp) : -Number(r.amount_egp));
    return json({ entries: res.rows, balance: +balance.toFixed(2) });
  }
  if (path === "/api/admin/petty-cash" && method === "POST") {
    const missing = requireFields(body, ["type", "amount_egp", "date"]);
    if (missing) return err(`Missing field: ${missing}`);
    if (!["fund", "expense"].includes(body.type)) return err("النوع لازم يكون fund أو expense");
    const amount = Number(body.amount_egp);
    if (!(amount > 0)) return err("القيمة لازم تكون رقم موجب");
    // No cap here on purpose: if an expense pushes the balance below zero,
    // that negative balance means the admin paid out of their own pocket
    // and the company owes them that amount back — it's tracked, not blocked.
    const res = await db.execute({
      sql: `INSERT INTO petty_cash (type, amount_egp, date, description, created_by) VALUES (?,?,?,?,?) RETURNING *`,
      args: [body.type, amount, body.date, body.description || null, admin.id],
    });
    return json({ entry: res.rows[0] }, 201);
  }
  const pettyCashDeleteMatch = path.match(/^\/api\/admin\/petty-cash\/(\d+)$/);
  if (pettyCashDeleteMatch && method === "DELETE") {
    if (!pinOk(body)) return err("كود الأمان غلط", 403);
    const pcId = Number(pettyCashDeleteMatch[1]);
    const cur = await db.execute({ sql: "SELECT * FROM petty_cash WHERE id = ?", args: [pcId] });
    if (cur.rows[0] && cur.rows[0].linked_transaction_id) {
      await db.execute({ sql: "DELETE FROM company_transactions WHERE id = ?", args: [cur.rows[0].linked_transaction_id] });
    }
    await db.execute({ sql: "DELETE FROM petty_cash WHERE id = ?", args: [pcId] });
    return json({ ok: true });
  }

  // Link/unlink a petty-cash EXPENSE to Company Expenses — mirrors the same
  // details and uses the ORIGINAL registration date, not the linking date.
  const pcLinkMatch = path.match(/^\/api\/admin\/petty-cash\/(\d+)\/link-company-expense$/);
  if (pcLinkMatch && method === "POST") {
    if (!pinOk(body)) return err("كود الأمان غلط", 403);
    const pcId = Number(pcLinkMatch[1]);
    const cur = await db.execute({ sql: "SELECT * FROM petty_cash WHERE id = ?", args: [pcId] });
    const entry = cur.rows[0];
    if (!entry) return err("Entry not found", 404);
    if (entry.type !== "expense") return err("الربط ده متاح بس لمصروفات العهدة");
    if (entry.linked_transaction_id) return err("المصروف ده متضاف بالفعل لمصروفات الشركة", 409);
    const txRes = await db.execute({
      sql: `INSERT INTO company_transactions (type, amount_egp, date, description, created_by) VALUES ('expense',?,?,?,?) RETURNING id`,
      args: [entry.amount_egp, entry.date, (entry.description || "") + " (من العهدة)", admin.id],
    });
    await db.execute({ sql: "UPDATE petty_cash SET linked_transaction_id = ? WHERE id = ?", args: [txRes.rows[0].id, pcId] });
    return json({ ok: true });
  }
  const pcUnlinkMatch = path.match(/^\/api\/admin\/petty-cash\/(\d+)\/unlink-company-expense$/);
  if (pcUnlinkMatch && method === "POST") {
    if (!pinOk(body)) return err("كود الأمان غلط", 403);
    const pcId = Number(pcUnlinkMatch[1]);
    const cur = await db.execute({ sql: "SELECT * FROM petty_cash WHERE id = ?", args: [pcId] });
    const entry = cur.rows[0];
    if (!entry || !entry.linked_transaction_id) return err("مفيش ربط لإلغائه", 404);
    await db.execute({ sql: "DELETE FROM company_transactions WHERE id = ?", args: [entry.linked_transaction_id] });
    await db.execute({ sql: "UPDATE petty_cash SET linked_transaction_id = NULL WHERE id = ?", args: [pcId] });
    return json({ ok: true });
  }

  if (path === "/api/admin/set-role" && method === "POST") {
    if (!pinOk(body)) return err("كود الأمان غلط", 403);
    const missing = requireFields(body, ["employee_id", "role"]);
    if (missing) return err(`Missing field: ${missing}`);
    if (!["employee", "admin"].includes(body.role)) return err("invalid role");
    if (body.role === "employee" && Number(body.employee_id) === admin.id) {
      return err("منقدرش تشيل صلاحية الأدمن بتاعتك انت نفسك", 400);
    }
    await db.execute({ sql: "UPDATE employees SET role = ? WHERE id = ?", args: [body.role, body.employee_id] });
    return json({ ok: true });
  }

  // ---------- probation -> permanent (unlocks leave requests) — PIN required ----------
  if (path === "/api/admin/set-probation" && method === "POST") {
    if (!pinOk(body)) return err("كود الأمان غلط", 403);
    const missing = requireFields(body, ["employee_id"]);
    if (missing) return err(`Missing field: ${missing}`);
    const isProbation = body.is_probation ? 1 : 0;
    await db.execute({ sql: "UPDATE employees SET is_probation = ? WHERE id = ?", args: [isProbation, body.employee_id] });
    return json({ ok: true });
  }

  // ---------- full employee info (no PIN — password/answer are hashed and never included) ----------
  // ---------- Auto Overtime switch (PIN required) ----------
  // ON  -> effective from the 1st of the current month, so the whole current
  //        month is covered; earlier (settled) months are untouched.
  // OFF -> effective from today, so days already worked this month keep it.
  const autoOtMatch = path.match(/^\/api\/admin\/employees\/(\d+)\/auto-overtime$/);
  if (autoOtMatch && method === "POST") {
    if (!pinOk(body)) return err("كود الأمان غلط", 403);
    const empId = Number(autoOtMatch[1]);
    const target = (await db.execute({ sql: "SELECT id, name FROM employees WHERE id = ?", args: [empId] })).rows[0];
    if (!target) return err("Employee not found", 404);
    const enable = body.enabled === true || body.enabled === 1 || body.enabled === "1";
    const today = cairoDateStr();
    const effectiveFrom = enable ? today.slice(0, 8) + "01" : today;
    try {
      // Drop any later/same-day changes so the newest choice always wins.
      await db.execute({ sql: "DELETE FROM employee_overtime_policy WHERE employee_id = ? AND effective_from >= ?", args: [empId, effectiveFrom] });
      await db.execute({
        sql: "INSERT INTO employee_overtime_policy (employee_id, enabled, effective_from, set_by) VALUES (?,?,?,?)",
        args: [empId, enable ? 1 : 0, effectiveFrom, admin.id],
      });
    } catch (e) {
      return err("لازم تشغّل schema_v30 الأول على قاعدة البيانات", 500);
    }
    await logAdminAction(db, empId, enable ? "auto_overtime_on" : "auto_overtime_off",
      (enable ? "فعّل" : "ألغى") + " الإدمن الأوفرتايم التلقائي لـ " + target.name + " (من " + effectiveFrom + ")", admin.id);
    return json({ ok: true, auto_overtime: await getAutoOvertimeState(db, empId) });
  }

  const fullInfoMatch = path.match(/^\/api\/admin\/employees\/(\d+)\/full$/);
  if (fullInfoMatch && method === "GET") {
    const empId = Number(fullInfoMatch[1]);
    const res = await db.execute({ sql: "SELECT * FROM employees WHERE id = ?", args: [empId] });
    const emp = res.rows[0];
    if (!emp) return err("Employee not found", 404);

    const [penRes, notRes, bonRes] = await Promise.all([
      db.execute({
        sql: `SELECT p.*, c.name as created_by_name, d.name as deleted_by_name FROM penalties p
              LEFT JOIN employees c ON c.id = p.created_by
              LEFT JOIN employees d ON d.id = p.deleted_by
              WHERE p.employee_id = ? ORDER BY p.date DESC`,
        args: [empId],
      }),
      db.execute({
        sql: `SELECT n.*, c.name as created_by_name, d.name as deleted_by_name FROM notices n
              LEFT JOIN employees c ON c.id = n.created_by
              LEFT JOIN employees d ON d.id = n.deleted_by
              WHERE n.employee_id = ? ORDER BY n.date DESC`,
        args: [empId],
      }),
      db.execute({
        sql: `SELECT b.*, c.name as created_by_name, d.name as deleted_by_name FROM bonuses b
              LEFT JOIN employees c ON c.id = b.created_by
              LEFT JOIN employees d ON d.id = b.deleted_by
              WHERE b.employee_id = ? ORDER BY b.date DESC`,
        args: [empId],
      }),
    ]);
    const activePenalties = penRes.rows.filter((p) => !p.deleted_at);
    const activeNotices = notRes.rows.filter((n) => !n.deleted_at);
    const activeBonuses = bonRes.rows.filter((b) => !b.deleted_at);
    const autoOt = await getAutoOvertimeState(db, empId);

    return json({
      auto_overtime: autoOt,
      employee: { ...adminEmployeeView(emp, (await getCurrentSalaryMap(db, [empId]))[empId]), created_at: emp.created_at, secret_q: emp.secret_q },
      penalties: penRes.rows,
      penalties_active_count: activePenalties.length,
      notices: notRes.rows,
      notices_active_count: activeNotices.length,
      bonuses: bonRes.rows,
      bonuses_active_count: activeBonuses.length,
    });
  }

  function pinOk(body) {
    return pinOkShared(env, body);
  }

  // ---------- reset an employee's password (PIN required) ----------
  const resetPwMatch = path.match(/^\/api\/admin\/employees\/(\d+)\/reset-password$/);
  if (resetPwMatch && method === "POST") {
    if (!pinOk(body)) return err("كود الأمان غلط", 403);
    if (!body.new_password) return err("ادخل باسورد جديد");
    const targetId = Number(resetPwMatch[1]);
    const newHash = await makeSecretHash(body.new_password);
    await db.execute({ sql: "UPDATE employees SET password_hash = ? WHERE id = ?", args: [newHash, targetId] });
    await db.execute({ sql: "DELETE FROM sessions WHERE employee_id = ?", args: [targetId] });
    return json({ ok: true });
  }

  // ---------- deactivate an employee (PIN required) — replaces permanent delete.
  // The employees row is NEVER removed, so every historical report (project
  // cost, project hours, monthly reports) that joins against it stays
  // accurate forever. The employee just can't log in or appear in active
  // lists anymore.
  const deactivateEmpMatch = path.match(/^\/api\/admin\/employees\/(\d+)\/deactivate$/);
  if (deactivateEmpMatch && method === "POST") {
    if (!pinOk(body)) return err("كود الأمان غلط", 403);
    const targetId = Number(deactivateEmpMatch[1]);
    if (targetId === admin.id) return err("منقدرش تعطّل حسابك انت نفسك", 400);
    const cur = await db.execute({ sql: "SELECT * FROM employees WHERE id = ?", args: [targetId] });
    if (!cur.rows[0]) return err("Employee not found", 404);
    if (!cur.rows[0].is_active) return err("الموظف ده متعطل بالفعل", 409);
    await db.execute({
      sql: "UPDATE employees SET is_active = 0, deactivated_at = datetime('now'), deactivated_by = ? WHERE id = ?",
      args: [admin.id, targetId],
    });
    await db.execute({ sql: "DELETE FROM sessions WHERE employee_id = ?", args: [targetId] });
    return json({ ok: true });
  }

  const reactivateEmpMatch = path.match(/^\/api\/admin\/employees\/(\d+)\/reactivate$/);
  if (reactivateEmpMatch && method === "POST") {
    if (!pinOk(body)) return err("كود الأمان غلط", 403);
    const targetId = Number(reactivateEmpMatch[1]);
    const cur = await db.execute({ sql: "SELECT * FROM employees WHERE id = ?", args: [targetId] });
    if (!cur.rows[0]) return err("Employee not found", 404);
    if (cur.rows[0].is_active) return err("الموظف ده أصلاً شغال", 409);
    await db.execute({
      sql: "UPDATE employees SET is_active = 1, deactivated_at = NULL, deactivated_by = NULL WHERE id = ?",
      args: [targetId],
    });
    return json({ ok: true });
  }

  // ---------- repair tool: recompute casual_balance/annual_balance/sick_balance
  // for EVERY employee directly from their actual approved leave_requests,
  // instead of trusting whatever number is currently stored. Never touches
  // casual_extra_used/annual_extra_used (the manual pre-system adjustment).
  if (path === "/api/admin/recompute-leave-balances" && method === "POST") {
    if (!pinOk(body)) return err("كود الأمان غلط", 403);
    const empRes = await db.execute("SELECT id FROM employees");
    const results = [];
    for (const emp of empRes.rows) {
      const leaveRes = await db.execute({
        sql: "SELECT type, date, end_date FROM leave_requests WHERE employee_id = ? AND status = 'approved'",
        args: [emp.id],
      });
      let casual = 0, annual = 0, sick = 0;
      for (const r of leaveRes.rows) {
        const days = workingDaysInRange(r.date, r.end_date || r.date).length;
        if (r.type === "casual") casual += days;
        else if (r.type === "sick") sick += days;
        else annual += days;
      }
      await db.execute({
        sql: "UPDATE employees SET casual_balance = ?, annual_balance = ?, sick_balance = ? WHERE id = ?",
        args: [casual, annual, sick, emp.id],
      });
      results.push({ employee_id: emp.id, casual_used: casual, annual_used: annual, sick_used: sick });
    }
    return json({ ok: true, recomputed: results });
  }

  if (path === "/api/admin/deactivated-employees" && method === "GET") {
    const search = (url.searchParams.get("search") || "").trim();
    let sql = `SELECT e.*, a.name as deactivated_by_name FROM employees e
               LEFT JOIN employees a ON a.id = e.deactivated_by
               WHERE e.is_active = 0`;
    const args = [];
    if (search) { sql += " AND (e.name LIKE ? OR e.emp_code LIKE ?)"; args.push("%" + search + "%", "%" + search + "%"); }
    sql += " ORDER BY e.deactivated_at DESC";
    const res = await db.execute({ sql, args });
    const salaryMap = await getCurrentSalaryMap(db, res.rows.map((e) => e.id));
    return json({ employees: res.rows.map((e) => adminEmployeeView(e, salaryMap[e.id])) });
  }

  // ---------- reverse an already-decided request: approved<->rejected (PIN required) ----------
  const redecideMatch = path.match(/^\/api\/admin\/requests\/(leave|overtime|financial|offclock|permission)\/(\d+)\/redecide$/);
  if (redecideMatch && method === "POST") {
    if (!pinOk(body)) return err("كود الأمان غلط", 403);
    if (!["approve", "reject"].includes(body.action)) return err("action must be approve or reject");
    return await redecideRequest(db, admin, redecideMatch[1], Number(redecideMatch[2]), body.action);
  }

  return err("Not found", 404);
}

async function decideLeave(db, admin, requestId, body) {
  if (!["approve", "reject"].includes(body.action)) return err("action must be approve or reject");
  const res = await db.execute({ sql: "SELECT * FROM leave_requests WHERE id = ?", args: [requestId] });
  const request = res.rows[0];
  if (!request) return err("Request not found", 404);
  if (request.status !== "pending") return err("Request already decided", 409);

  if (body.action === "approve") {
    const empRes = await db.execute({ sql: "SELECT * FROM employees WHERE id = ?", args: [request.employee_id] });
    const emp = empRes.rows[0];
    const field = leaveBalanceField(request.type);
    const extraField = leaveExtraField(request.type);
    const days = workingDaysInRange(request.date, request.end_date || request.date).length;
    const quota = LEAVE_QUOTAS[request.type]; // undefined for sick — no cap
    if (quota !== undefined) {
      const usedSoFar = (Number(emp[field]) || 0) + (extraField ? (Number(emp[extraField]) || 0) : 0);
      const remaining = quota - usedSoFar;
      if (remaining < days) return err(`رصيد الإجازة مش كفاية (متبقي ${remaining} من ${quota}، مطلوب ${days})`, 409);
    }
    await db.execute({ sql: `UPDATE employees SET ${field} = ${field} + ? WHERE id = ?`, args: [days, request.employee_id] });
  }

  await db.execute({
    sql: "UPDATE leave_requests SET status = ?, decided_at = datetime('now'), decided_by = ? WHERE id = ?",
    args: [body.action === "approve" ? "approved" : "rejected", admin.id, requestId],
  });
  await createNotification(
    db, request.employee_id, "request_decided",
    body.action === "approve" ? "تم قبول طلب الإجازة" : "تم رفض طلب الإجازة",
    "طلب الإجازة من " + request.date + (request.end_date ? " لحد " + request.end_date : "") + " — " + (body.action === "approve" ? "اتوافق عليه" : "اترفض"),
    "leave_request", requestId
  );
  return json({ ok: true });
}

const REQUEST_TABLE_BY_KIND = {
  leave: "leave_requests", financial: "financial_requests",
  offclock: "offclock_requests", permission: "permission_requests",
};

// Reverses an ALREADY-decided request (approved<->rejected). Only leave
// requests have a persisted side effect (the balance counter) that needs
// correcting — every other kind is computed fresh from the status column
// each time a report or list is fetched, so just flipping the status is
// enough to make it correct everywhere (admin lists, employee view, reports).
async function redecideRequest(db, admin, kind, requestId, action) {
  const table = REQUEST_TABLE_BY_KIND[kind];
  if (!table) return err("invalid kind", 400);
  const newStatus = action === "approve" ? "approved" : "rejected";

  const res = await db.execute({ sql: `SELECT * FROM ${table} WHERE id = ?`, args: [requestId] });
  const request = res.rows[0];
  if (!request) return err("Request not found", 404);
  if (request.status === "pending") return err("الطلب لسه معلق — استخدم زرار الموافقة/الرفض العادي", 400);
  if (request.status === newStatus) return json({ ok: true, unchanged: true });

  if (kind === "leave") {
    const field = leaveBalanceField(request.type);
    const extraField = leaveExtraField(request.type);
    const days = workingDaysInRange(request.date, request.end_date || request.date).length;
    const quota = LEAVE_QUOTAS[request.type]; // undefined for sick — no cap
    if (request.status === "approved" && newStatus === "rejected") {
      // was approved (days already counted as used) → now reversed to rejected: undo the usage
      await db.execute({ sql: `UPDATE employees SET ${field} = MAX(0, ${field} - ?) WHERE id = ?`, args: [days, request.employee_id] });
    } else if (request.status === "rejected" && newStatus === "approved") {
      // was rejected (no usage counted) → now approved: count the usage, but check quota first
      const empRes = await db.execute({ sql: "SELECT * FROM employees WHERE id = ?", args: [request.employee_id] });
      const emp = empRes.rows[0];
      if (quota !== undefined) {
        const usedSoFar = (Number(emp[field]) || 0) + (extraField ? (Number(emp[extraField]) || 0) : 0);
        const remaining = quota - usedSoFar;
        if (remaining < days) return err(`رصيد الإجازة مش كفاية (متبقي ${remaining} من ${quota}، مطلوب ${days})`, 409);
      }
      await db.execute({ sql: `UPDATE employees SET ${field} = ${field} + ? WHERE id = ?`, args: [days, request.employee_id] });
    }
  }

  await db.execute({
    sql: `UPDATE ${table} SET status = ?, decided_at = datetime('now'), decided_by = ? WHERE id = ?`,
    args: [newStatus, admin.id, requestId],
  });
  return json({ ok: true });
}

// Generic list/decide for financial_requests, offclock_requests, permission_requests —
// they all share the same shape (employee_id, status, requested_at, decided_at, decided_by).
const REQUEST_TABLES = new Set(["financial_requests", "offclock_requests", "permission_requests"]);

// Admin-only "who worked on what, on a given day" — shows the FULL project
// classification (code, name, category, type, sub_code) since this view is
// for the admin, unlike the employee-facing simplified code+name+letter.
async function adminTasksByDay(db, employeeId, dateStr) {
  const date = (dateStr && /^\d{4}-\d{2}-\d{2}$/.test(dateStr)) ? dateStr : cairoDateStr();
  let sql = `SELECT DISTINCT t.*, e.name as employee_name, e.emp_code,
                    p.code as p_code, p.name as p_name, p.category, p.type, p.sub_code, p.simple_label
             FROM tasks t
             JOIN employees e ON e.id = t.employee_id
             JOIN task_segments ts ON ts.task_id = t.id
             LEFT JOIN projects p ON p.id = t.project_id
             WHERE ts.date = ? AND t.deleted_at IS NULL`;
  const args = [date];
  if (employeeId && employeeId !== "all") { sql += " AND t.employee_id = ?"; args.push(Number(employeeId)); }
  sql += " ORDER BY e.emp_code ASC, t.created_at ASC";
  const res = await db.execute({ sql, args });
  return json({ date, tasks: await attachDeliveryStatus(db, await attachSegments(db, res.rows)) });
}

// For the "Deadlines & Delivery Status" admin section — every task in the
// given month (or all-time), full project detail, per-task delivery status.
async function adminTasksByMonth(db, employeeId, monthStr) {
  const isAll = monthStr === "all";
  let sql = `SELECT t.*, e.name as employee_name, e.emp_code,
                    p.code as p_code, p.name as p_name, p.category, p.type, p.sub_code, p.simple_label
             FROM tasks t
             JOIN employees e ON e.id = t.employee_id
             LEFT JOIN projects p ON p.id = t.project_id
             WHERE t.deleted_at IS NULL`;
  const args = [];
  if (!isAll) { sql += " AND t.date LIKE ?"; args.push(monthLikePattern(monthStr)); }
  if (employeeId && employeeId !== "all") { sql += " AND t.employee_id = ?"; args.push(Number(employeeId)); }
  sql += " ORDER BY e.emp_code ASC, t.created_at ASC";
  const res = await db.execute({ sql, args });
  return json({ tasks: await attachDeliveryStatus(db, await attachSegments(db, res.rows)) });
}

async function adminBirthdays(db) {
  const res = await db.execute("SELECT id, emp_code, name, birth_date FROM employees WHERE birth_date IS NOT NULL AND is_active = 1 ORDER BY emp_code ASC");
  const list = res.rows.map((e) => ({
    id: e.id, emp_code: e.emp_code, name: e.name, birth_date: e.birth_date,
    is_today: isBirthdayToday(e.birth_date),
    days_until: daysUntilBirthday(e.birth_date),
  }));
  list.sort((a, b) => a.days_until - b.days_until);
  return json({ birthdays: list });
}

async function adminEmployeesStatus(db) {
  const today = cairoDateStr();
  const yesterday = addDaysToDateStr(today, -1);

  const [attRes, brkRes, empRes] = await Promise.all([
    db.execute({ sql: "SELECT * FROM attendance WHERE date IN (?, ?) ORDER BY employee_id ASC, created_at ASC", args: [yesterday, today] }),
    db.execute({ sql: "SELECT * FROM breaks WHERE date = ? ORDER BY employee_id ASC, created_at ASC", args: [today] }),
    db.execute("SELECT id, emp_code, name FROM employees WHERE is_active = 1 ORDER BY emp_code ASC"),
  ]);

  const attByEmp = {};
  for (const r of attRes.rows) (attByEmp[r.employee_id] = attByEmp[r.employee_id] || []).push(r);
  const brkByEmp = {};
  for (const r of brkRes.rows) (brkByEmp[r.employee_id] = brkByEmp[r.employee_id] || []).push(r);

  const statuses = empRes.rows.map((emp) => {
    const attRows = attByEmp[emp.id] || [];
    const brkRows = brkByEmp[emp.id] || [];

    let openBreak = null;
    for (const b of brkRows) if (!b.end_time) openBreak = b;

    let pendingIn = null;
    for (const a of attRows) {
      if (a.action === "sign_in") pendingIn = a;
      else if (a.action === "sign_out") pendingIn = null;
    }

    let lastSignOutToday = null;
    for (let i = attRows.length - 1; i >= 0; i--) {
      if (attRows[i].action === "sign_out" && attRows[i].date === today) { lastSignOutToday = attRows[i]; break; }
    }

    // Today's breaks, closed ones first — each with start/end/duration so
    // Team Overview can show the full list under the employee's name, even
    // when they've taken more than one break today.
    const breaksToday = brkRows
      .filter((b) => !!b.end_time)
      .map((b) => ({ start_time: b.start_time, end_time: b.end_time, duration: b.duration }));

    const base = { id: emp.id, emp_code: emp.emp_code, name: emp.name, breaks_today: breaksToday };

    if (openBreak) {
      return { ...base, status: "break", since: openBreak.created_at, break_start_time: openBreak.start_time };
    }
    if (pendingIn) {
      return { ...base, status: "signed_in", since: pendingIn.created_at, sign_in_time: pendingIn.time };
    }
    if (lastSignOutToday) {
      let totalSecs = 0, pin = null;
      for (const a of attRows) {
        if (a.action === "sign_in") pin = a;
        else if (a.action === "sign_out" && pin) {
          if (a.date === today) {
            const inMs = new Date(pin.created_at + "Z").getTime();
            const outMs = new Date(a.created_at + "Z").getTime();
            if (outMs > inMs) totalSecs += Math.floor((outMs - inMs) / 1000);
          }
          pin = null;
        }
      }
      return { ...base, status: "signed_out", sign_out_time: lastSignOutToday.time, worked_seconds: totalSecs };
    }
    return { ...base, status: "not_signed_in" };
  });

  return json({ statuses });
}

const REQUEST_TABLE_TO_TYPE = { financial_requests: "financial", offclock_requests: "offclock", permission_requests: "permission", leave_requests: "leave" };

async function adminListRequests(db, table, status, monthStr) {
  if (!REQUEST_TABLES.has(table)) return err("invalid table", 400);
  const month = monthLikePattern(monthStr);
  const dateCol = table === "financial_requests" ? "r.requested_at" : "r.date";
  const orderBy = status === "pending" ? "r.requested_at ASC" : "r.decided_at DESC";
  const reqType = REQUEST_TABLE_TO_TYPE[table];
  const res = await db.execute({
    sql: `SELECT r.*, e.name as employee_name, e.emp_code, a.name as decided_by_name,
                 (SELECT COUNT(*) FROM request_attachments ra WHERE ra.request_type = ? AND ra.request_id = r.id) as has_attachment
          FROM ${table} r
          JOIN employees e ON e.id = r.employee_id
          LEFT JOIN employees a ON a.id = r.decided_by
          WHERE r.status = ? AND ${dateCol} LIKE ? ORDER BY ${orderBy}`,
    args: [reqType, status, month],
  });
  return json({ requests: res.rows });
}

async function decideSimple(db, admin, table, requestId, body) {
  if (!REQUEST_TABLES.has(table)) return err("invalid table", 400);
  if (!["approve", "reject"].includes(body.action)) return err("action must be approve or reject");
  const res = await db.execute({ sql: `SELECT * FROM ${table} WHERE id = ?`, args: [requestId] });
  const request = res.rows[0];
  if (!request) return err("Request not found", 404);
  if (request.status !== "pending") return err("Request already decided", 409);

  await db.execute({
    sql: `UPDATE ${table} SET status = ?, decided_at = datetime('now'), decided_by = ? WHERE id = ?`,
    args: [body.action === "approve" ? "approved" : "rejected", admin.id, requestId],
  });
  const kindTitles = { financial_requests: "طلب مالي", offclock_requests: "طلب إذن خروج من البصمة", permission_requests: "طلب إذن انصراف" };
  const kindTitle = kindTitles[table] || "طلب";
  // Notification related_type uses the "_request" suffix (matching every
  // other request-decision notification below) — NOT the same as
  // REQUEST_TABLE_TO_TYPE above, which intentionally uses short-form keys
  // for the unrelated attachment-lookup system and must stay untouched.
  const NOTIF_RELATED_TYPE = { financial_requests: "financial_request", offclock_requests: "offclock_request", permission_requests: "permission_request" };
  await createNotification(
    db, request.employee_id, "request_decided",
    body.action === "approve" ? "تم قبول " + kindTitle : "تم رفض " + kindTitle,
    null, NOTIF_RELATED_TYPE[table] || null, requestId
  );
  return json({ ok: true });
}

const REQUEST_KIND_META = [
  { table: "leave_requests", kind: "leave", detail: (r) => "Leave (" + (r.type === "casual" ? "Casual / عارضة" : "Annual / اعتيادية") + ")" },
  { table: "financial_requests", kind: "financial", detail: (r) => "EGP " + r.amount_egp + " / مستحقات مالية" },
  { table: "offclock_requests", kind: "offclock", detail: (r) => r.hours + "h Off-clock / ساعات خارج البصمة" },
  { table: "permission_requests", kind: "permission", detail: (r) => r.hours + "h Permission / اذن انصراف" },
];

async function adminAllRequests(db, status) {
  const results = [];
  for (const meta of REQUEST_KIND_META) {
    const res = await db.execute({
      sql: `SELECT r.*, e.name as employee_name, e.emp_code, a.name as decided_by_name
            FROM ${meta.table} r
            JOIN employees e ON e.id = r.employee_id
            LEFT JOIN employees a ON a.id = r.decided_by
            WHERE r.status = ?`,
      args: [status],
    });
    for (const row of res.rows) {
      results.push({
        id: row.id,
        kind: meta.kind,
        employee_name: row.employee_name,
        emp_code: row.emp_code,
        date: row.date || (row.requested_at ? row.requested_at.slice(0, 10) : null),
        detail: meta.detail(row),
        reason: row.reason || row.note || null,
        status: row.status,
        requested_at: row.requested_at,
        decided_at: row.decided_at,
        decided_by_name: row.decided_by_name || null,
      });
    }
  }
  results.sort((a, b) => String(b.decided_at || b.requested_at || "").localeCompare(String(a.decided_at || a.requested_at || "")));
  return json({ requests: results });
}

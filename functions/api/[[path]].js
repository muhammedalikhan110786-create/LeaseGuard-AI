const json = (data, status = 200, extraHeaders = {}) =>
  new Response(JSON.stringify(data), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
      ...extraHeaders
    }
  });

const bad = (message, status = 400) => json({ error: message }, status);
const id = () => crypto.randomUUID();
const enc = new TextEncoder();

const hex = b =>
  [...new Uint8Array(b)].map(x => x.toString(16).padStart(2, "0")).join("");

async function sha(text) {
  return hex(await crypto.subtle.digest("SHA-256", enc.encode(text)));
}

async function passwordHash(password, salt) {
  const material = await crypto.subtle.importKey(
    "raw",
    enc.encode(password),
    "PBKDF2",
    false,
    ["deriveBits"]
  );

  const bits = await crypto.subtle.deriveBits({
    name: "PBKDF2",
    salt: enc.encode(salt),
    iterations: 100000, // Cloudflare Workers PBKDF2 maximum
    hash: "SHA-256"
  }, material, 256);

  return `${salt}:${hex(bits)}`;
}

async function verifyPassword(password, stored) {
  if (!stored || !stored.includes(":")) return false;
  const [salt] = stored.split(":");
  return (await passwordHash(password, salt)) === stored;
}

function cookieToken(req) {
  const raw = req.headers.get("Cookie") || "";
  const match = raw.match(/(?:^|;\s*)lg_session=([^;]+)/);
  return match ? decodeURIComponent(match[1]) : null;
}

async function auth(req, env) {
  const token = cookieToken(req);
  if (!token) return null;

  const tokenHash = await sha(token);

  return await env.DB.prepare(`
    SELECT users.id, users.name, users.email
    FROM sessions
    JOIN users ON users.id = sessions.user_id
    WHERE sessions.token_hash = ?
    AND sessions.expires_at > datetime('now')
  `).bind(tokenHash).first();
}

const setCookie = token =>
  `lg_session=${encodeURIComponent(token)}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=604800`;

const clearCookie =
  "lg_session=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0";

const parse = async req => {
  try {
    return await req.json();
  } catch {
    return {};
  }
};

const num = v => Number.isFinite(Number(v)) ? Number(v) : 0;

export async function onRequest({ request, env }) {
  try {
    if (!env.DB) {
      return bad("D1 database binding DB is missing.", 503);
    }

    const url = new URL(request.url);
    const path = url.pathname.replace(/^\/api\/?/, "");
    const method = request.method;

    if (method === "OPTIONS") {
      return new Response(null, {
        headers: {
          "access-control-allow-methods": "GET,POST,PUT,DELETE,OPTIONS",
          "access-control-allow-headers": "content-type"
        }
      });
    }

    // REAL DATABASE HEALTH CHECK
    if (path === "health" && method === "GET") {
      try {
        const check = await env.DB.prepare("SELECT 1 AS db_ok").first();

        return json({
          ok: true,
          service: "LeaseGuard AI API",
          database: check?.db_ok === 1 ? "connected" : "error"
        });
      } catch {
        return json({
          ok: false,
          service: "LeaseGuard AI API",
          database: "error",
          error: "D1 query failed. Check database binding."
        }, 503);
      }
    }

    // USER REGISTRATION
    if (path === "auth/register" && method === "POST") {
      const b = await parse(request);

      const name = String(b.name || "").trim();
      const email = String(b.email || "").trim().toLowerCase();
      const password = String(b.password || "");

      if (
        name.length < 2 ||
        name.length > 100 ||
        !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) ||
        email.length > 254 ||
        password.length < 10 ||
        password.length > 128
      ) {
        return bad("Enter a valid name and email. Password must be 10–128 characters.");
      }

      const existing = await env.DB.prepare(
        "SELECT id FROM users WHERE email = ?"
      ).bind(email).first();

      if (existing) {
        return bad("An account with this email already exists.", 409);
      }

      const userId = id();
      const salt = crypto.randomUUID().replaceAll("-", "");
      const hash = await passwordHash(password, salt);

      const token = crypto.randomUUID() + crypto.randomUUID();
      const tokenHash = await sha(token);

      try {
        await env.DB.batch([
          env.DB.prepare(
            "INSERT INTO users(id,name,email,password_hash) VALUES(?,?,?,?)"
          ).bind(userId, name, email, hash),

          env.DB.prepare(
            "INSERT INTO sessions(token_hash,user_id,expires_at) VALUES(?,?,datetime('now','+7 days'))"
          ).bind(tokenHash, userId)
        ]);
      } catch {
        const duplicate = await env.DB.prepare(
          "SELECT id FROM users WHERE email = ?"
        ).bind(email).first().catch(() => null);

        if (duplicate) {
          return bad("An account with this email already exists.", 409);
        }

        return bad("Account could not be created. Check D1 binding and schema.", 503);
      }

      return json({
        user: { id: userId, name, email }
      }, 201, {
        "set-cookie": setCookie(token)
      });
    }

    // USER LOGIN
    if (path === "auth/login" && method === "POST") {
      const b = await parse(request);

      const email = String(b.email || "").trim().toLowerCase();
      const password = String(b.password || "");

      const key = (request.headers.get("CF-Connecting-IP") || "") + "|" + email;
      const fails = await env.DB.prepare("SELECT COUNT(*) n FROM login_attempts WHERE key=? AND at>datetime('now','-15 minutes')").bind(key).first();
      if (fails.n >= 8) return bad("Too many attempts. Try again in 15 minutes.", 429);

      const user = await env.DB.prepare(
        "SELECT * FROM users WHERE email = ?"
      ).bind(email).first();

      if (!user || !(await verifyPassword(password, user.password_hash))) {
        await env.DB.prepare("INSERT INTO login_attempts(key) VALUES(?)").bind(key).run();
        await env.DB.prepare("DELETE FROM login_attempts WHERE at<datetime('now','-1 day')").run();
        return bad("Email or password is incorrect.", 401);
      }

      const token = crypto.randomUUID() + crypto.randomUUID();

      // remove this user's expired sessions so the table does not keep growing
      await env.DB.prepare(
        "DELETE FROM sessions WHERE user_id = ? AND expires_at <= datetime('now')"
      ).bind(user.id).run();

      await env.DB.prepare(
        "INSERT INTO sessions(token_hash,user_id,expires_at) VALUES(?,?,datetime('now','+7 days'))"
      ).bind(await sha(token), user.id).run();

      return json({
        user: {
          id: user.id,
          name: user.name,
          email: user.email
        }
      }, 200, {
        "set-cookie": setCookie(token)
      });
    }

    // USER LOGOUT
    if (path === "auth/logout" && method === "POST") {
      const token = cookieToken(request);

      if (token) {
        await env.DB.prepare(
          "DELETE FROM sessions WHERE token_hash = ?"
        ).bind(await sha(token)).run();
      }

      return json({ ok: true }, 200, {
        "set-cookie": clearCookie
      });
    }

    // CHECK LOGIN SESSION
    const user = await auth(request, env);

    if (path === "auth/me" && method === "GET") {
      return user ? json({ user }) : bad("Not signed in.", 401);
    }

    if (!user) {
      return bad("Please sign in to continue.", 401);
    }

    const uid = user.id;
    const body = await parse(request);

    if (path === "auth/password" && method === "POST") {
      const next = String(body.next || "");
      if (next.length < 10 || next.length > 128) return bad("New password must be 10–128 characters.");
      const row = await env.DB.prepare("SELECT password_hash FROM users WHERE id=?").bind(uid).first();
      if (!(await verifyPassword(String(body.current || ""), row.password_hash))) return bad("Current password is incorrect.");
      await env.DB.batch([
        env.DB.prepare("UPDATE users SET password_hash=? WHERE id=?").bind(await passwordHash(next, id().replaceAll("-", "")), uid),
        env.DB.prepare("DELETE FROM sessions WHERE user_id=? AND token_hash<>?").bind(uid, await sha(cookieToken(request)))
      ]);
      return json({ ok: true });
    }

    const tables = {
      properties: {
        table: "properties",
        fields: ["name", "address", "property_type", "rentable_area", "currency"],
        required: ["name"]
      },
      tenants: {
        table: "tenants",
        fields: ["property_id", "name", "unit", "email", "phone", "rentable_area", "status"],
        required: ["property_id", "name"]
      },
      leases: {
        table: "leases",
        fields: ["tenant_id", "start_date", "end_date", "base_rent", "cam_share_pct", "cam_cap", "cam_exclusions", "renewal_notice_days", "notes"],
        required: ["tenant_id", "start_date", "end_date"]
      },
      expenses: {
        table: "expenses",
        fields: ["property_id", "category", "description", "amount", "expense_date", "recoverable"],
        required: ["property_id", "category", "description", "amount", "expense_date"]
      },
      insurance: {
        table: "insurance",
        fields: ["tenant_id", "policy_name", "insurer", "coverage_amount", "expiry_date", "status", "notes"],
        required: ["tenant_id", "expiry_date"]
      }
    };

    // DASHBOARD
    if (path === "dashboard" && method === "GET") {
      const [p, t, e, i, l] = await Promise.all([
        env.DB.prepare("SELECT COUNT(*) n FROM properties WHERE user_id=?").bind(uid).first(),
        env.DB.prepare("SELECT COUNT(*) n FROM tenants WHERE user_id=? AND status='Active'").bind(uid).first(),
        env.DB.prepare("SELECT COALESCE(SUM(amount),0) n FROM expenses WHERE user_id=? AND recoverable=1 AND strftime('%Y',expense_date)=strftime('%Y','now')").bind(uid).first(),
        env.DB.prepare("SELECT COUNT(*) n FROM insurance WHERE user_id=? AND expiry_date<=date('now','+30 days')").bind(uid).first(),
        env.DB.prepare("SELECT COUNT(*) n FROM leases WHERE user_id=? AND end_date<=date('now','+180 days') AND end_date>=date('now')").bind(uid).first()
      ]);

      return json({
        properties: p.n,
        tenants: t.n,
        recoverableExpenses: e.n,
        insuranceDue: i.n,
        leasesExpiring: l.n
      });
    }

    // CAM PREVIEW
    if (path === "cam/preview" && method === "POST") {
      const propertyId = String(body.property_id || "");
      const year = String(body.year || new Date().getFullYear());

      const prop = await env.DB.prepare(
        "SELECT id,name FROM properties WHERE id=? AND user_id=?"
      ).bind(propertyId, uid).first();

      if (!prop) return bad("Property not found.", 404);

      const expense = await env.DB.prepare(
        "SELECT COALESCE(SUM(amount),0) total FROM expenses WHERE user_id=? AND property_id=? AND recoverable=1 AND strftime('%Y',expense_date)=?"
      ).bind(uid, propertyId, year).first();

      const tenants = await env.DB.prepare(
        "SELECT t.id,t.name,t.unit,t.rentable_area,COALESCE(l.cam_share_pct,0) cam_share_pct,COALESCE(l.cam_cap,0) cam_cap FROM tenants t LEFT JOIN leases l ON l.tenant_id=t.id AND l.user_id=t.user_id WHERE t.user_id=? AND t.property_id=? AND t.status='Active'"
      ).bind(uid, propertyId).all();

      const totalArea = tenants.results.reduce(
        (s, x) => s + num(x.rentable_area), 0
      );

      const rows = tenants.results.map(t => {
        const share = t.cam_share_pct > 0
          ? t.cam_share_pct / 100
          : (totalArea ? num(t.rentable_area) / totalArea : 0);

        const gross = num(expense.total) * share;
        const capped = t.cam_cap > 0 ? Math.min(gross, t.cam_cap) : gross;

        return {
          tenant: t.name,
          unit: t.unit,
          area: t.rentable_area,
          sharePercent: +(share * 100).toFixed(2),
          grossShare: +gross.toFixed(2),
          cap: t.cam_cap || null,
          estimatedCharge: +capped.toFixed(2)
        };
      });

      return json({
        property: prop.name,
        year,
        totalRecoverableExpenses: num(expense.total),
        tenantCount: rows.length,
        allocationMethod: "Lease CAM share when provided; otherwise rentable-area pro rata",
        rows,
        note: "Planning estimate only. Verify lease-specific exclusions, caps, base years, gross-ups and prior payments before billing."
      });
    }

    // CRUD RESOURCES
    const [resource, recordId] = path.split("/");

    if (tables[resource]) {
      const cfg = tables[resource];

      if (method === "GET") {
        let sql = `SELECT * FROM ${cfg.table} WHERE user_id=?`;
        const params = [uid];

        if (url.searchParams.get("property_id") && ["tenants", "expenses"].includes(resource)) {
          sql += " AND property_id=?";
          params.push(url.searchParams.get("property_id"));
        }

        sql += " ORDER BY created_at DESC";

        const result = await env.DB.prepare(sql).bind(...params).all();
        return json(result.results);
      }

      if (method === "POST") {
        for (const f of cfg.required) {
          if (body[f] === undefined || body[f] === "") {
            return bad(`${f} is required.`);
          }
        }

        if (resource === "tenants" || resource === "expenses") {
          const p = await env.DB.prepare(
            "SELECT id FROM properties WHERE id=? AND user_id=?"
          ).bind(body.property_id, uid).first();

          if (!p) return bad("Select a property belonging to your account.");
        }

        if (resource === "leases" || resource === "insurance") {
          const t = await env.DB.prepare(
            "SELECT id FROM tenants WHERE id=? AND user_id=?"
          ).bind(body.tenant_id, uid).first();

          if (!t) return bad("Select a tenant belonging to your account.");
        }

        const rid = id();
        const fields = cfg.fields;

        const vals = fields.map(f =>
          body[f] === undefined
            ? (f === "currency" ? "USD"
              : f === "status" ? "Active"
              : f === "recoverable" ? 1
              : f === "renewal_notice_days" ? 180
              : "")
            : body[f]
        );

        const columns = ["id", "user_id", ...fields];
        const placeholders = columns.map(() => "?").join(",");

        await env.DB.prepare(
          `INSERT INTO ${cfg.table}(${columns.join(",")}) VALUES(${placeholders})`
        ).bind(rid, uid, ...vals).run();

        return json({ id: rid, ok: true }, 201);
      }

      if (method === "PUT" && recordId) {
        const fields = cfg.fields.filter(f => body[f] !== undefined);

        if (!fields.length) return bad("No fields to update.");

        // linked records must belong to the signed-in user
        for (const [f, parent] of [["property_id", "properties"], ["tenant_id", "tenants"]]) {
          if (fields.includes(f)) {
            const owned = await env.DB.prepare(`SELECT id FROM ${parent} WHERE id=? AND user_id=?`)
              .bind(body[f], uid).first();
            if (!owned) return bad("Linked record does not belong to your account.");
          }
        }

        const sql = `UPDATE ${cfg.table} SET ${fields.map(f => `${f}=?`).join(",")} WHERE id=? AND user_id=?`;

        const res = await env.DB.prepare(sql)
          .bind(...fields.map(f => body[f]), recordId, uid)
          .run();

        return json({ ok: res.meta.changes > 0 });
      }

      if (method === "DELETE" && recordId) {
        const res = await env.DB.prepare(
          `DELETE FROM ${cfg.table} WHERE id=? AND user_id=?`
        ).bind(recordId, uid).run();

        return json({ ok: res.meta.changes > 0 });
      }
    }

    // ALERTS
    if (path === "alerts" && method === "GET") {
      const [ins, leases] = await Promise.all([
        env.DB.prepare(
          "SELECT i.id,i.expiry_date,i.policy_name,t.name tenant_name,t.unit FROM insurance i JOIN tenants t ON t.id=i.tenant_id WHERE i.user_id=? AND i.expiry_date<=date('now','+45 days') ORDER BY i.expiry_date"
        ).bind(uid).all(),

        env.DB.prepare(
          "SELECT l.id,l.end_date,l.renewal_notice_days,t.name tenant_name,t.unit FROM leases l JOIN tenants t ON t.id=l.tenant_id WHERE l.user_id=? AND date(l.end_date,'-'||l.renewal_notice_days||' days')<=date('now','+45 days') AND l.end_date>=date('now') ORDER BY l.end_date"
        ).bind(uid).all()
      ]);

      return json({
        insurance: ins.results,
        leases: leases.results
      });
    }

    return bad("API route not found.", 404);

  } catch (error) {
    console.error("LeaseGuard API error:", error);

    return bad(
      "A server error occurred. Check Cloudflare Pages Function logs.",
      500
    );
  }
  }

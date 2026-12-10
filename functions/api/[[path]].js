LEASEGUARD AI â€” FIX PATCH (10 Dec 2026)
======================================

This patch targets the current GitHub repository:
muhammedalikhan110786-create/LeaseGuard-AI

It does NOT replace the whole website. It fixes two backend weaknesses:
1) /api/health now checks whether D1 can actually execute a query.
2) Signup inserts the user and session in one D1 batch, avoiding half-created accounts.

BEFORE YOU START
----------------
- Download/keep a backup of functions/api/[[path]].js.
- Open GitHub repository â†’ functions â†’ api â†’ [[path]].js.
- Edit this file directly in GitHub.
- Do not change schema.sql; these changes use the existing schema.

CHANGE 1 â€” REAL DATABASE HEALTH CHECK
--------------------------------------
Find this exact line:

  if (path === "health" && method === "GET") return json({ok:true, service:"LeaseGuard AI API"});

Replace it with:

  if (path === "health" && method === "GET") {
    try {
      const check = await env.DB.prepare("SELECT 1 AS db_ok").first();
      return json({ok:true, service:"LeaseGuard AI API", database:check?.db_ok === 1 ? "connected" : "error"});
    } catch (error) {
      return json({ok:false, service:"LeaseGuard AI API", database:"error",
        error:"D1 query failed. Check the Cloudflare Pages D1 binding and apply schema.sql."}, 503);
    }
  }

CHANGE 2 â€” ATOMIC SIGNUP
------------------------
In the same file, find the entire registration block beginning with:

  if (path === "auth/register" && method === "POST") {

and ending immediately before:

  if (path === "auth/login" && method === "POST") {

Replace that entire registration block with:

  if (path === "auth/register" && method === "POST") {
    const b = await parse(request);
    const name = String(b.name || "").trim();
    const email = String(b.email || "").trim().toLowerCase();
    const password = String(b.password || "");

    if (name.length < 2 || name.length > 100 ||
        !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) ||
        email.length > 254 || password.length < 10 || password.length > 128) {
      return bad("Enter a valid name and email. Password must be 10â€“128 characters.");
    }

    const existing = await env.DB.prepare(
      "SELECT id FROM users WHERE email=?"
    ).bind(email).first();

    if (existing) return bad("An account with this email already exists.", 409);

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
    } catch (error) {
      // Handles duplicate email races without exposing database details.
      const duplicate = await env.DB.prepare(
        "SELECT id FROM users WHERE email=?"
      ).bind(email).first().catch(() => null);
      if (duplicate) return bad("An account with this email already exists.", 409);
      return bad("Account could not be created. Check the D1 database binding and schema, then try again.", 503);
    }

    return new Response(JSON.stringify({
      user: { id:userId, name, email }
    }), {
      status: 201,
      headers: {
        "content-type":"application/json; charset=utf-8",
        "set-cookie":setCookie(token),
        "cache-control":"no-store"
      }
    });
  }

DEPLOY / TEST
-------------
1. Commit the edit to main.
2. Wait for Cloudflare Pages deployment to finish.
3. Open your live site's /api/health endpoint.
   Expected success:
   {"ok":true,"service":"LeaseGuard AI API","database":"connected"}
4. If it says database error:
   Cloudflare Dashboard â†’ Workers & Pages â†’ your Pages project â†’ Settings
   â†’ Functions â†’ D1 database bindings.
   Confirm variable name is exactly DB and it points to database leaseguard-db.
   Save and redeploy.
5. Confirm D1 database has the tables by running:
   SELECT name FROM sqlite_master WHERE type='table';
6. Try creating an account using an email not already registered.

IMPORTANT
---------
- The health endpoint checks D1 connectivity, not whether every table exists.
- Do not paste passwords, API tokens, or Cloudflare secrets into chat.
- This patch does not add password-reset email, document storage, or AI lease review.
  Those require additional services and configuration; they are not honestly â€œworkingâ€
  just because a button or screen is present.
- The current CAM screen is an estimate only, not a lease-accurate final reconciliation.

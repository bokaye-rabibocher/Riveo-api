import { neon } from "@neondatabase/serverless";
import { SignJWT, jwtVerify } from "jose";
import { NextResponse } from "next/server";

export const sql = neon(process.env.DATABASE_URL);

export const PERMISSIONS = {
  DG: ["users:manage", "finance:write", "finance:approve", "sales:write", "clients:write", "hr:write", "production:write", "inventory:write", "reports:review"],
  DAF: ["finance:write", "sales:write", "clients:write", "inventory:write", "reports:submit"],
  DOM: ["sales:write", "clients:write", "inventory:write", "reports:submit"],
  DRH: ["hr:write", "inventory:write", "reports:submit"],
  DT: ["production:write", "inventory:write", "reports:submit"],
};

export const json = (data, status = 200) =>
  NextResponse.json(data, { status, headers: { "Cache-Control": "no-store" } });

function secretKey() {
  const s = process.env.JWT_SECRET;
  if (!s || s.length < 32) throw new Error("JWT_SECRET manquant ou trop court (32 caractères minimum)");
  return new TextEncoder().encode(s);
}

export async function signToken(userId) {
  return new SignJWT({})
    .setProtectedHeader({ alg: "HS256" })
    .setSubject(userId)
    .setIssuedAt()
    .setExpirationTime("8h")
    .sign(secretKey());
}

export async function audit(actorId, action, entityName, entityId, details) {
  const d = details ? JSON.stringify(details) : null;
  await sql`INSERT INTO audit_logs (actor_id, action, entity_name, entity_id, details)
            VALUES (${actorId}, ${action}, ${entityName}, ${entityId}, ${d}::jsonb)`;
}

export async function requireAuth(request, { permission, allowMustChange = false } = {}) {
  const header = request.headers.get("authorization") || "";
  const token = header.startsWith("Bearer ") ? header.slice(7) : null;
  if (!token) return { error: json({ error: "Non authentifié" }, 401) };

  let payload;
  try {
    ({ payload } = await jwtVerify(token, secretKey()));
  } catch {
    return { error: json({ error: "Session expirée ou invalide" }, 401) };
  }

  const rows = await sql`SELECT id, username, full_name, role, is_active, must_change_password
                         FROM users WHERE id = ${payload.sub}`;
  const user = rows[0];
  if (!user || !user.is_active) return { error: json({ error: "Compte désactivé" }, 403) };

  if (user.must_change_password && !allowMustChange) {
    return { error: json({ error: "Changement de mot de passe obligatoire", code: "MUST_CHANGE_PASSWORD" }, 403) };
  }
  if (permission && !PERMISSIONS[user.role]?.includes(permission)) {
    return { error: json({ error: "Permission refusée" }, 403) };
  }
  return { user };
}

import bcrypt from "bcryptjs";
import { sql, json, signToken, audit, PERMISSIONS } from "../../../lib/auth";

const DUMMY_HASH = bcrypt.hashSync("mot-de-passe-factice", 12);

export async function POST(request) {
  let body;
  try {
    body = await request.json();
  } catch {
    return json({ error: "Requête invalide" }, 400);
  }
  const username = String(body.username || "").trim().toLowerCase();
  const password = String(body.password || "");
  if (!username || !password) return json({ error: "Identifiant et mot de passe requis" }, 400);

  const recent = await sql`SELECT count(*)::int AS n FROM audit_logs
    WHERE action = 'LOGIN_FAILED' AND entity_id = ${username}
    AND created_at > now() - interval '15 minutes'`;
  if (recent[0].n >= 5) {
    return json({ error: "Trop de tentatives. Réessayez dans 15 minutes." }, 429);
  }

  const rows = await sql`SELECT id, username, full_name, role, password_hash, is_active, must_change_password
                         FROM users WHERE username = ${username}`;
  const user = rows[0];
  const ok = await bcrypt.compare(password, user ? user.password_hash : DUMMY_HASH);

  if (!user || !ok || !user.is_active) {
    await audit(user ? user.id : null, "LOGIN_FAILED", "users", username, null);
    return json({ error: "Identifiants incorrects" }, 401);
  }

  await audit(user.id, "LOGIN_OK", "users", user.id, null);
  const token = await signToken(user.id);
  return json({
    token,
    user: {
      id: user.id,
      username: user.username,
      fullName: user.full_name,
      role: user.role,
      mustChangePassword: user.must_change_password,
    },
    permissions: PERMISSIONS[user.role],
  });
}

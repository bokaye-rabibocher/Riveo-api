import bcrypt from "bcryptjs";
import { sql, json, signToken, audit, requireAuth } from "../../../lib/auth";

export async function POST(request) {
  const auth = await requireAuth(request, { allowMustChange: true });
  if (auth.error) return auth.error;

  let body;
  try {
    body = await request.json();
  } catch {
    return json({ error: "Requête invalide" }, 400);
  }
  const current = String(body.currentPassword || "");
  const next = String(body.newPassword || "");

  if (next.length < 10) return json({ error: "Le nouveau mot de passe doit avoir au moins 10 caractères" }, 400);
  if (next === current) return json({ error: "Le nouveau mot de passe doit être différent" }, 400);

  const rows = await sql`SELECT password_hash FROM users WHERE id = ${auth.user.id}`;
  if (!(await bcrypt.compare(current, rows[0].password_hash))) {
    return json({ error: "Mot de passe actuel incorrect" }, 401);
  }

  const hash = await bcrypt.hash(next, 12);
  await sql`UPDATE users SET password_hash = ${hash}, must_change_password = false, updated_at = now()
            WHERE id = ${auth.user.id}`;
  await audit(auth.user.id, "PASSWORD_CHANGED", "users", auth.user.id, null);

  return json({ ok: true, token: await signToken(auth.user.id) });
}

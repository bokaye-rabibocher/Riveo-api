import { json, requireAuth, PERMISSIONS } from "../../../lib/auth";

export async function GET(request) {
  const auth = await requireAuth(request, { allowMustChange: true });
  if (auth.error) return auth.error;
  const u = auth.user;
  return json({
    user: {
      id: u.id,
      username: u.username,
      fullName: u.full_name,
      role: u.role,
      mustChangePassword: u.must_change_password,
    },
    permissions: PERMISSIONS[u.role],
  });
}

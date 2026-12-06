export default async (request) => {
  if (request.method !== 'POST') return Response.json({ error: 'Method not allowed' }, { status: 405 });
  const url = process.env.SUPABASE_URL, anon = process.env.SUPABASE_ANON_KEY, service = process.env.SUPABASE_SERVICE_ROLE_KEY;
  if (!url || !anon || !service) return Response.json({ error: 'Admin user management is not configured' }, { status: 503 });
  const token = request.headers.get('authorization')?.replace(/^Bearer\s+/i, '');
  if (!token) return Response.json({ error: 'Unauthorized' }, { status: 401 });
  const headers = { apikey: service, Authorization: `Bearer ${service}`, 'Content-Type': 'application/json' };
  try {
    const who = await fetch(`${url}/auth/v1/user`, { headers: { apikey: anon, Authorization: `Bearer ${token}` } });
    if (!who.ok) return Response.json({ error: 'Unauthorized' }, { status: 401 });
    const user = await who.json();
    const admin = await fetch(`${url}/rest/v1/profiles?id=eq.${encodeURIComponent(user.id)}&select=platform_role`, { headers });
    const roles = await admin.json();
    if (!admin.ok || roles[0]?.platform_role !== 'ADMIN') return Response.json({ error: 'Forbidden' }, { status: 403 });
    const { email, fullName, businessId } = await request.json();
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email || '') || !/^[0-9a-f-]{36}$/i.test(businessId || '')) return Response.json({ error: 'Invalid input' }, { status: 400 });
    const invite = await fetch(`${url}/auth/v1/invite`, { method: 'POST', headers, body: JSON.stringify({ email, data: { full_name: String(fullName || '').slice(0,100) } }) });
    const invited = await invite.json();
    if (!invite.ok) return Response.json({ error: invited.msg || invited.message || 'Invite failed' }, { status: 400 });
    const membership = await fetch(`${url}/rest/v1/memberships`, { method: 'POST', headers: { ...headers, Prefer: 'return=minimal' }, body: JSON.stringify({ user_id: invited.id, business_id: businessId, role: 'OWNER' }) });
    if (!membership.ok) return Response.json({ error: 'User invited; membership could not be created' }, { status: 502 });
    return Response.json({ invited: true });
  } catch { return Response.json({ error: 'Request failed' }, { status: 400 }); }
};

export default async (request) => {
  if (request.method !== 'POST') return Response.json({ error: 'Method not allowed' }, { status: 405 });
  const url = process.env.SUPABASE_URL, key = process.env.SUPABASE_ANON_KEY;
  if (!url || !key) return Response.json({ error: 'Analytics is not configured' }, { status: 503 });
  try {
    const body = await request.json();
    const response = await fetch(`${url}/rest/v1/rpc/collect_event`, {
      method: 'POST', headers: { apikey: key, Authorization: `Bearer ${key}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ p_slug: body.slug, p_event_type: body.eventType, p_source: body.source, p_target: body.target || '', p_session_id: body.sessionId })
    });
    if (!response.ok) return Response.json({ error: 'Event was rejected' }, { status: response.status === 429 ? 429 : 400 });
    return Response.json({ accepted: await response.json() });
  } catch { return Response.json({ error: 'Invalid request' }, { status: 400 }); }
};

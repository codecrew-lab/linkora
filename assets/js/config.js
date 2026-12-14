// Public connection settings for the LINKORA backend (Supabase).
//
// Only the project URL and the *anon* (publishable) key belong here. The
// service-role key must never appear in browser code. While the first two
// values are empty the app says plainly that it is not connected.
export const config = {
  supabaseUrl: 'https://ossyryzkucqgybztuecj.supabase.co',
  supabaseAnonKey: 'sb_publishable_PBuQDqVg863j6k4CkZnoFA_3j6sHvFN', // publishable key: safe in browser code
  realtime: 'supabase',  // 'supabase' in production; the preview server uses 'sse'
  vapidPublicKey: '',    // Web Push public key; leave empty to keep Web Push off
};

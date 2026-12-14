// Public connection settings for the LINKORA backend (Supabase).
//
// Only the project URL and the *anon* (publishable) key belong here. The
// service-role key must never appear in browser code. While the first two
// values are empty the app says plainly that it is not connected.
export const config = {
  supabaseUrl: '',       // e.g. https://abcdefgh.supabase.co
  supabaseAnonKey: '',   // the project's anon / publishable key
  realtime: 'supabase',  // 'supabase' in production; the preview server uses 'sse'
  vapidPublicKey: '',    // Web Push public key; leave empty to keep Web Push off
};

// Public connection settings for the LINKORA backend (Supabase).
//
// Only the project URL and the *anon* (publishable) key belong here. The
// service-role key must never appear in browser code. While the first two
// values are empty the app says plainly that it is not connected.
export const config = {
  supabaseUrl: 'https://ossyryzkucqgybztuecj.supabase.co',
  supabaseAnonKey: 'sb_publishable_PBuQDqVg863j6k4CkZnoFA_3j6sHvFN', // publishable key: safe in browser code
  realtime: 'supabase',  // 'supabase' in production; the preview server uses 'sse'
  vapidPublicKey: 'BIEOT9wiy_KAnF7KU-JYZNIdTTsmnUmB0AyIG4Q7zo9sfISWJ_HUQ1JJFFXv8jujuODGXHdcwIg3_uVMMW4ZkVc', // Web Push public key (safe in browser code)
};

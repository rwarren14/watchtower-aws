declare namespace Cloudflare {
  interface Env {
    DB?: D1Database;
    BUCKET?: R2Bucket;
    WATCH_LOGIN?: string;
    WATCH_INVITE_SENDER?: string;
    WATCH_OWNER_HASH?: string;
    WATCH_OWNER_EMAIL?: string;
    WATCH_MONITOR_HASH?: string;
    WATCH_INVITATIONS_HASH?: string;
    WATCH_PEPPER?: string;
  }
}

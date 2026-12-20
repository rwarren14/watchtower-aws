import {sqliteTable,text,integer} from "drizzle-orm/sqlite-core";
export const vault=sqliteTable("vault",{
 id:text("id").primaryKey(), salt:text("salt").notNull(), verifier:text("verifier").notNull(),
 temporary:integer("temporary").notNull(), expires:integer("expires").notNull(),
 failures:integer("failures").notNull(), locked:integer("locked").notNull()
});
export const sessions=sqliteTable("sessions",{
 proof:text("proof").primaryKey(), owner:text("owner").notNull(), scope:text("scope").notNull(),
 expires:integer("expires").notNull(),version:text("version").notNull()
});
export const alerts=sqliteTable("alerts",{
 id:text("id").primaryKey(), data:text("data").notNull(), revision:text("revision").notNull(),
 updated:integer("updated").notNull(), status:text("status").notNull(), saved:integer("saved").notNull(),
 baseline:integer("baseline").notNull()
});
export const runs=sqliteTable("runs",{
 id:text("id").primaryKey(), checked:integer("checked").notNull(), outcome:text("outcome").notNull(),
 catalog:text("catalog").notNull(), total:integer("total").notNull(), detail:text("detail").notNull(), count:integer("count").notNull()
});

// The original owner is pinned in runtime configuration and cannot be changed
// via the roster. An invitation becomes a membership in the same row.
export const members=sqliteTable("members",{
 email:text("email").primaryKey(),
 userId:text("user_id").unique(),
 role:text("role",{enum:["admin","analyst","viewer"]}).notNull(),
 disabled:integer("disabled").notNull().default(0),
 expires:integer("expires"),
 version:text("version").notNull(),
 created:integer("created").notNull(),
 changed:integer("changed").notNull(),
 changedBy:text("changed_by").notNull(),
 delivery:text("delivery").notNull().default("draft"),
 dispatchId:text("dispatch_id").unique(),
 inviteHash:text("invite_hash").unique(),
 sentAt:integer("sent_at"),
 issue:text("issue")
});

export const inviteChecks=sqliteTable("invite_checks",{
 id:integer("id").primaryKey(), checked:integer("checked").notNull()
});

// Expiring, hashed source IP buckets limit anonymous sign-in attempts.
export const authLimits=sqliteTable("auth_limits",{
 id:text("id").primaryKey(),
 until:integer("until").notNull(),
 attempts:integer("attempts").notNull()
});

CREATE TABLE `auth_limits` (
	`id` text PRIMARY KEY NOT NULL,
	`until` integer NOT NULL,
	`attempts` integer NOT NULL
);
--> statement-breakpoint
ALTER TABLE `members` ADD `invite_hash` text;--> statement-breakpoint
CREATE UNIQUE INDEX `members_invite_hash_unique` ON `members` (`invite_hash`);
CREATE TABLE `members` (
	`email` text PRIMARY KEY NOT NULL,
	`user_id` text,
	`role` text NOT NULL,
	`disabled` integer DEFAULT 0 NOT NULL,
	`expires` integer,
	`version` text NOT NULL,
	`created` integer NOT NULL,
	`changed` integer NOT NULL,
	`changed_by` text NOT NULL
);
--> statement-breakpoint
CREATE UNIQUE INDEX `members_user_id_unique` ON `members` (`user_id`);
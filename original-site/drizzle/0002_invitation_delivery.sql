CREATE TABLE `invite_checks` (
	`id` integer PRIMARY KEY NOT NULL,
	`checked` integer NOT NULL
);
--> statement-breakpoint
ALTER TABLE `members` ADD `delivery` text DEFAULT 'draft' NOT NULL;--> statement-breakpoint
ALTER TABLE `members` ADD `dispatch_id` text;--> statement-breakpoint
ALTER TABLE `members` ADD `sent_at` integer;--> statement-breakpoint
ALTER TABLE `members` ADD `issue` text;--> statement-breakpoint
CREATE UNIQUE INDEX `members_dispatch_id_unique` ON `members` (`dispatch_id`);
CREATE TABLE `alerts` (
	`id` text PRIMARY KEY NOT NULL,
	`data` text NOT NULL,
	`revision` text NOT NULL,
	`updated` integer NOT NULL,
	`status` text NOT NULL,
	`saved` integer NOT NULL,
	`baseline` integer NOT NULL
);
--> statement-breakpoint
CREATE TABLE `runs` (
	`id` text PRIMARY KEY NOT NULL,
	`checked` integer NOT NULL,
	`outcome` text NOT NULL,
	`catalog` text NOT NULL,
	`total` integer NOT NULL,
	`detail` text NOT NULL,
	`count` integer NOT NULL
);
--> statement-breakpoint
CREATE TABLE `sessions` (
	`proof` text PRIMARY KEY NOT NULL,
	`owner` text NOT NULL,
	`scope` text NOT NULL,
	`expires` integer NOT NULL,
	`version` text NOT NULL
);
--> statement-breakpoint
CREATE TABLE `vault` (
	`id` text PRIMARY KEY NOT NULL,
	`salt` text NOT NULL,
	`verifier` text NOT NULL,
	`temporary` integer NOT NULL,
	`expires` integer NOT NULL,
	`failures` integer NOT NULL,
	`locked` integer NOT NULL
);

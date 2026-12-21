CREATE TABLE `personal_reviews` (
	`owner` text NOT NULL,
	`alert_id` text NOT NULL,
	`revision` text NOT NULL,
	`status` text NOT NULL,
	`saved` integer NOT NULL,
	PRIMARY KEY(`owner`, `alert_id`)
);

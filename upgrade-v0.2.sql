-- Run once on a v0.1 database after backup and stopping cron.
ALTER TABLE EMAILV_tests DROP INDEX address,
 ADD COLUMN subject VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin NULL AFTER address,
 ADD UNIQUE KEY subject (subject);
UPDATE EMAILV_tests SET status='expired' WHERE status='pending' AND subject IS NULL;

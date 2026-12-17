-- Run once on installations upgraded from v0.3.7.
ALTER TABLE EMAILV_tests ADD COLUMN sender_email VARCHAR(254) NULL AFTER address;
-- Then open Sender backfill from the History page to parse saved headers.

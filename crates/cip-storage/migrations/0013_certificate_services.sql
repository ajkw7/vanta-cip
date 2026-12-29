-- The services besides `service_id` that serve the same certificate, such as hosts
-- that share a wildcard certificate. Rows stored before this have only the one in
-- `service_id`; the next scan of the others adds them.
ALTER TABLE certificates
    ADD COLUMN IF NOT EXISTS additional_service_ids UUID[] NOT NULL DEFAULT '{}';

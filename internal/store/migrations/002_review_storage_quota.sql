ALTER TABLE tenants
    ADD COLUMN review_storage_bytes bigint NOT NULL DEFAULT 0
    CHECK (review_storage_bytes >= 0);

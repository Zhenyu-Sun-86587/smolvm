-- An original disk mounted read-only owns the same exclusive slot as a writer.
-- An attachment of a named immutable snapshot has no row here.
CREATE TABLE IF NOT EXISTS product_volume_original_reads (
    attachment_id TEXT PRIMARY KEY REFERENCES product_volume_attachments(attachment_id)
);

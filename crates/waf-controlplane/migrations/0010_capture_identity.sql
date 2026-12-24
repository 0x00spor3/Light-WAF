-- SPDX-License-Identifier: Apache-2.0
--
-- A request id is not a key. Nodes older than 1.0.12 number their requests from 0, so two nodes, or one
-- node before and after a restart, use the same ids: with `request_id` as the primary key the second
-- capture was dropped, and the first was shown for both events.
--
-- No surrogate key: it would rewrite a table that can hold gigabytes of bodies, and nothing refers to a
-- capture by its own id.

ALTER TABLE request_captures DROP CONSTRAINT request_captures_pkey;
-- In a replicated database (a publication that includes deletes) Postgres refuses to delete from a table
-- with no key, and the retention could not remove captured cookies and bodies any more.
ALTER TABLE request_captures REPLICA IDENTITY FULL;
-- When the request arrived, on the node's clock. NULL: an older node (`captured_at` stands in).
ALTER TABLE request_captures ADD COLUMN requested_at TIMESTAMPTZ;
CREATE INDEX request_captures_request_id_idx ON request_captures (request_id);

-- SPDX-FileCopyrightText: 2026 0x00spor3
-- SPDX-License-Identifier: Apache-2.0
--
-- Node agents report on every poll, and say how often that is, so that a node whose agent stopped no
-- longer looks like one with nothing new to say. NULL: reported by an agent that sends only changes.

ALTER TABLE node_rule_status ADD COLUMN IF NOT EXISTS poll_interval_seconds BIGINT;

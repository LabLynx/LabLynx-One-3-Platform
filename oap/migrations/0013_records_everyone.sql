-- SPDX-License-Identifier: AGPL-3.0-only
-- Copyright (c) 2026 LabLynx, Inc.
--
-- The records every signed-in person may read, found from an index.
--
-- A list of everything a person may read looks for what their own team holds and what is open to everyone, apart. The
-- first has an index. The second had none, so finding the few open records meant passing over all of them: over a
-- second on a million records for someone whose own team holds few of them, against the 300 ms target.
CREATE INDEX records_everyone_ix ON oap.records (kind_id) WHERE canread_base >= 40;

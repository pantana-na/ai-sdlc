-- =============================================================================
-- 02_indexes_and_fts.sql
-- Post-Load Search & ScaNN Vector Indexes (Batch <= 10 backfill DDLs per LRO)
-- =============================================================================

CREATE SEARCH INDEX ServicesSearchIdx ON Services (search_tokens);
CREATE SEARCH INDEX ApisSearchIdx ON Apis (search_tokens);
CREATE SEARCH INDEX RequirementsSearchIdx ON Requirements (search_tokens);
CREATE SEARCH INDEX DocumentChunksSearchIdx ON DocumentChunks (search_tokens);

CREATE VECTOR INDEX DocumentChunksEmbeddingIdx
ON DocumentChunks (embedding)
WHERE embedding IS NOT NULL
OPTIONS (
  distance_type = 'COSINE',
  tree_depth = 2,
  num_leaves = 100
);

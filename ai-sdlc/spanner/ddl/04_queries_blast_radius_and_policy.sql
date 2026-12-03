-- =============================================================================
-- 04_queries_blast_radius_and_policy.sql
-- Reference ISO GQL MATCH TRAIL + Server-Side RRF (k=60) Queries (INV-08)
-- =============================================================================

-- Query A: Cycle-safe multi-hop API blast radius + governing requirements & ADRs
GRAPH SdlcGraph
MATCH TRAIL (caller:Service)-[:DEPENDS_ON|CALLS_API]->{1,4}(target:Api {api_id: @api_id})
RETURN DISTINCT
  caller.service_id AS impacted_service_id,
  caller.service_name AS impacted_service_name,
  caller.tier AS service_tier,
  target.api_id AS target_api_id,
  target.lifecycle_status AS api_status;

-- Query B: CTE-isolated ScaNN ANN + FTS Reciprocal Rank Fusion (RRF, k=60, no ROW_NUMBER)
WITH vec_top AS (
  SELECT chunk_id, source_path, section_heading, chunk_text
  FROM DocumentChunks@{FORCE_INDEX=DocumentChunksEmbeddingIdx}
  WHERE embedding IS NOT NULL
  ORDER BY APPROX_COSINE_DISTANCE(embedding, @query_embedding, options => JSON '{"num_leaves_to_search": 20}')
  LIMIT 20
),
fts_top AS (
  SELECT chunk_id, source_path, section_heading, chunk_text
  FROM DocumentChunks
  WHERE SEARCH(search_tokens, @query_text)
  ORDER BY SCORE(search_tokens, @query_text) DESC
  LIMIT 20
),
vec_ranked AS (
  SELECT item.chunk_id, item.source_path, item.section_heading, item.chunk_text, offset + 1 AS vec_rank
  FROM UNNEST(ARRAY(SELECT AS STRUCT * FROM vec_top)) AS item WITH OFFSET AS offset
),
fts_ranked AS (
  SELECT item.chunk_id, item.source_path, item.section_heading, item.chunk_text, offset + 1 AS fts_rank
  FROM UNNEST(ARRAY(SELECT AS STRUCT * FROM fts_top)) AS item WITH OFFSET AS offset
)
SELECT
  COALESCE(v.chunk_id, f.chunk_id) AS chunk_id,
  COALESCE(v.source_path, f.source_path) AS source_path,
  COALESCE(v.section_heading, f.section_heading) AS section_heading,
  (IFNULL(1.0 / (60.0 + v.vec_rank), 0.0) + IFNULL(1.0 / (60.0 + f.fts_rank), 0.0)) AS rrf_score
FROM vec_ranked v
FULL OUTER JOIN fts_ranked f ON v.chunk_id = f.chunk_id
ORDER BY rrf_score DESC
LIMIT 10;

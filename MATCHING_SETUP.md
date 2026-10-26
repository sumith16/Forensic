# FEMIS evidence matching setup

The matching module works locally without a separate database service. When `MATCHING_DATABASE_URL` is not set, 512-dimensional image embeddings and comparison-cache rows are stored in FEMIS's existing SQLite database. When `MATCHING_DATABASE_URL` is configured, the module uses PostgreSQL/pgvector instead. In either mode, case, evidence, user, permission, session, and audit data remain in SQLite during this phase. The matching API reads authorized photo paths from SQLite and stores only their paths, SHA-256 values, normalized embeddings, and comparison metadata in the matching store.

## Optional PostgreSQL / pgvector backend

PostgreSQL is optional. For a deployment that already operates PostgreSQL with pgvector 0.5 or later (required for the HNSW index), set `MATCHING_DATABASE_URL` to its connection string. Apply `migration_vector.sql` using a PostgreSQL account permitted to create the `vector` extension:

```powershell
$env:PGPASSWORD = "your-database-password"
psql "$env:MATCHING_DATABASE_URL" -f .\migration_vector.sql
```

If no URL is configured, FEMIS initializes compatible local `evidence_photos` and `photo_comparisons` tables in its existing SQLite database automatically; no additional database setup is required. Keep any PostgreSQL instance private to FEMIS. Neither backend stores uploaded comparison-image bytes.

## Local image model

Install Python 3.10 or later and the pinned OpenCLIP dependency into the project-local virtual environment:

```powershell
npm run matching:model:install
```

Start FEMIS normally. The server prefers the project-local virtual environment and starts the inference worker on a dynamically allocated loopback port, generating a per-process authentication token. This lets multiple FEMIS instances run without sending requests to another instance's worker. Set `IMAGE_EMBEDDING_PORT` only when a fixed port is required and ensure it is unused by any other FEMIS instance. It loads OpenCLIP `ViT-B-32-quickgelu` with its OpenAI pretrained weights. The first start downloads model weights into the local PyTorch cache; subsequent starts use that local cache. Image bytes are processed on the FEMIS machine and are not sent to a hosted inference API. Hugging Face's unauthenticated-request notice only concerns public model-download rate limits; inference is local and the notice does not indicate a failure. Set `HF_TOKEN` only if you already have a Hugging Face token and need higher model-download rate limits. If another Python environment is required, set `PYTHON_EXECUTABLE` to its full path.

The model outputs normalized 512-dimensional image vectors. The score is cosine similarity mapped to a percentage; result tiers are UI triage bands only and have not been validated for forensic use. Similarity scores must not be treated as identity probabilities or forensic conclusions.

The worker accepts images no larger than 10 MB and only JPEG, PNG, BMP, and WebP. The server validates extension/signature pairs, verifies stored evidence files against their SHA-256 value when available, and removes temporary upload files after each request.

## Operational notes

- PostgreSQL, when selected, uses the separate `MATCHING_DATABASE_URL`; `DATABASE_URL` and FEMIS's SQLite `DB_PATH` are not repurposed.
- `evidence_photos` references source evidence by numeric IDs because the source `cases` and `evidence` tables remain in SQLite during this phase. `photo_comparisons` has cascading foreign keys to the PostgreSQL photo rows.
- Matrix requests synchronize current evidence-photo records from SQLite, generate missing/changed embeddings locally, invalidate affected cached pairs, and calculate only uncached pairs.
- `compare_images` permission is checked on the page and every matching API route. Officer access is checked against the case assignment in SQLite.
- When using PostgreSQL, the API returns an explicit error if PostgreSQL is unavailable or the vector extension/schema is missing. In either mode, a missing local model returns an explicit error; FEMIS never fabricates a match result.

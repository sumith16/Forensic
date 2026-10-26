import argparse
import os
import sqlite3
from pathlib import Path

import psycopg
from langchain_chroma import Chroma
from langchain_huggingface import HuggingFaceEmbeddings

PROJECT_ROOT = Path(__file__).resolve().parent.parent
EMBEDDING_MODEL_DIR = PROJECT_ROOT / "models" / "embedding-model"


def embedding_model():
    if not EMBEDDING_MODEL_DIR.is_dir():
        raise RuntimeError(f"Missing local embedding model directory: {EMBEDDING_MODEL_DIR}")
    required = ("modules.json", "config_sentence_transformers.json")
    missing = [name for name in required if not (EMBEDDING_MODEL_DIR / name).is_file()]
    if missing:
        raise RuntimeError(
            f"Local embedding model directory is incomplete: {EMBEDDING_MODEL_DIR}. Missing: {', '.join(missing)}"
        )
    weight_patterns = ("*.safetensors", "*.bin", "*.pt", "*.ckpt")
    if not any(EMBEDDING_MODEL_DIR.rglob(pattern) for pattern in weight_patterns):
        raise RuntimeError(
            f"Local embedding model has no model weights in: {EMBEDDING_MODEL_DIR}. "
            "Place the complete offline model files locally before starting FEMIS RAG."
        )
    os.environ.setdefault("HF_HUB_OFFLINE", "1")
    os.environ.setdefault("TRANSFORMERS_OFFLINE", "1")
    return HuggingFaceEmbeddings(
        model_name=str(EMBEDDING_MODEL_DIR),
        model_kwargs={"local_files_only": True},
        encode_kwargs={"normalize_embeddings": True},
    )


def collect_documents(connection):
    is_sqlite = isinstance(connection, sqlite3.Connection)
    cursor = connection.cursor()
    if is_sqlite:
        cursor.execute("SELECT case_id, case_no, status, address, COALESCE(description, ''), opened_on FROM cases ORDER BY case_id")
        evidence_sql = "SELECT evidence_id, case_id, COALESCE(description, ''), processing_method, photo_date FROM evidence ORDER BY evidence_id"
        evidence_case_sql = "SELECT case_no FROM cases WHERE case_id = ?"
    else:
        cursor.execute("SELECT case_id::text, case_no, status, address, COALESCE(description, ''), opened_on FROM cases ORDER BY case_id")
        evidence_sql = "SELECT evidence_id::text, case_id::text, COALESCE(description, ''), processing_method, photo_date FROM evidence ORDER BY evidence_id"
        evidence_case_sql = "SELECT case_no FROM cases WHERE case_id = %s::uuid"

    documents = []
    for case_id, case_no, status, address, description, opened_on in cursor.fetchall():
        case_id = str(case_id)
        text = f"Case {case_no} (case ID {case_id})\nStatus: {status}\nLocation: {address}\nOpened: {opened_on}\nDescription: {description or 'None recorded'}"
        documents.append((f"case:{case_id}", text, case_id, case_no, "case"))

    cursor.execute(evidence_sql)
    for evidence_id, case_id, description, method, photo_date in cursor.fetchall():
        evidence_id, case_id = str(evidence_id), str(case_id)
        cursor.execute(evidence_case_sql, (case_id,))
        case = cursor.fetchone()
        if case:
            text = f"Evidence {evidence_id} in case {case[0]} (case ID {case_id}). Description: {description or 'None recorded'}. Processing: {method or 'Not specified'}. Photo date: {photo_date or 'Not specified'}."
            documents.append((f"evidence:{evidence_id}", text, case_id, case[0], "evidence"))
    return documents


def connect_database(database):
    if database.lower().startswith(("postgresql://", "postgres://")):
        return psycopg.connect(database)
    path = Path(database).resolve()
    if not path.is_file():
        raise RuntimeError(f"SQLite database was not found: {path}")
    connection = sqlite3.connect(f"file:{path.as_posix()}?mode=ro", uri=True)
    connection.row_factory = sqlite3.Row
    return connection


def sync_index(database, persist_directory):
    embeddings = embedding_model()
    store = Chroma(
        collection_name="femis_cases",
        persist_directory=str(Path(persist_directory).resolve()),
        embedding_function=embeddings,
    )
    with connect_database(database) as connection:
        documents = collect_documents(connection)

    collection = store._collection
    desired_ids = {item[0] for item in documents}
    existing_ids = collection.get(include=[])['ids']
    stale_ids = list(set(existing_ids) - desired_ids)
    if stale_ids:
        collection.delete(ids=stale_ids)

    for offset in range(0, len(documents), 64):
        batch = documents[offset:offset + 64]
        vectors = embeddings.embed_documents([item[1] for item in batch])
        collection.upsert(
            ids=[item[0] for item in batch],
            documents=[item[1] for item in batch],
            metadatas=[
                {"case_id": str(item[2]), "case_no": item[3], "section": item[4]}
                for item in batch
            ],
            embeddings=vectors,
        )
    return len(documents)


def main():
    parser = argparse.ArgumentParser(description="Index FEMIS case information locally.")
    parser.add_argument("--db", required=True)
    parser.add_argument("--persist", default="python-rag/chroma_db")
    args = parser.parse_args()

    count = sync_index(args.db, args.persist)
    print(f"Indexed {count} FEMIS document(s) in local ChromaDB.")

    return

    # Retained below only as unreachable legacy code.
    collection = None
    desired_ids = {item[0] for item in documents}
    existing_ids = collection.get(include=[])["ids"]
    stale_ids = [item_id for item_id in existing_ids if item_id not in desired_ids]
    if stale_ids:
        collection.delete(ids=stale_ids)

    for offset in range(0, len(documents), 64):
        batch = documents[offset:offset + 64]
        texts = [item[1] for item in batch]
        vectors = embeddings.embed_documents(texts)
        collection.upsert(
            ids=[item[0] for item in batch],
            documents=texts,
            metadatas=[
                {
                    "case_id": item[2],
                    "case_no": item[3],
                    "section": item[4],
                }
                for item in batch
            ],
            embeddings=vectors,
        )


if __name__ == "__main__":
    main()

import argparse
import json
import logging
import os
from pathlib import Path

import chromadb
import psycopg
import torch
from sentence_transformers import SentenceTransformer
from transformers import AutoModelForCausalLM, AutoTokenizer, BitsAndBytesConfig, pipeline

from sync import connect_database, sync_index

logging.basicConfig(level=os.environ.get("FEMIS_LOG_LEVEL", "INFO"), format="%(levelname)s %(message)s")
LOGGER = logging.getLogger("femis-rag")
PROJECT_ROOT = Path(__file__).resolve().parent.parent
EMBEDDING_MODEL_DIR = PROJECT_ROOT / "models" / "embedding-model"
GENERATIVE_MODEL_DIR = PROJECT_ROOT / "models" / "generative-model"


def fail(message, error=None):
    detail = str(error) if error else message
    LOGGER.error("%s%s", message, f": {detail}" if error else "")
    print(json.dumps({"answer": message, "citations": [], "error": detail}))
    raise SystemExit(1)


def validate_local_model(path, label):
    if not path.is_dir():
        raise RuntimeError(
            f"Missing local {label} model directory: {path}. "
            "Place the complete offline model files in this directory before starting FEMIS RAG."
        )

    required_files = {
        "embedding": ("modules.json", "config_sentence_transformers.json"),
        "generative": ("config.json", "tokenizer_config.json"),
    }
    missing = [name for name in required_files[label] if not (path / name).is_file()]
    if missing:
        raise RuntimeError(
            f"Local {label} model directory is incomplete: {path}. Missing: {', '.join(missing)}"
        )

    weight_suffixes = ("*.safetensors", "*.bin", "*.pt", "*.ckpt")
    if label == "embedding":
        weight_files = [item for pattern in weight_suffixes for item in path.rglob(pattern)]
        if not weight_files:
            raise RuntimeError(
                f"Local embedding model has no model weights in: {path}. "
                "Place the complete files locally before starting FEMIS RAG."
            )
    elif label == "generative":
        weight_files = [item for pattern in weight_suffixes for item in path.rglob(pattern)]
        shards = list(path.glob("model-*-of-*.safetensors"))
        if not weight_files and not shards:
            raise RuntimeError(
                f"Local generative model has no model weights in: {path}. "
                "Place the complete model weights locally before starting FEMIS RAG."
            )


def initialize_embedding_model():
    validate_local_model(EMBEDDING_MODEL_DIR, "embedding")
    LOGGER.info("Loading local embedding model: %s", EMBEDDING_MODEL_DIR)
    os.environ.setdefault("HF_HUB_OFFLINE", "1")
    os.environ.setdefault("TRANSFORMERS_OFFLINE", "1")
    return SentenceTransformer(
        str(EMBEDDING_MODEL_DIR),
        device="cuda" if torch.cuda.is_available() else "cpu",
        local_files_only=True,
        model_kwargs={"local_files_only": True},
    )


def initialize_generation_pipeline():
    validate_local_model(GENERATIVE_MODEL_DIR, "generative")
    LOGGER.info("Loading local generative model: %s", GENERATIVE_MODEL_DIR)
    os.environ.setdefault("HF_HUB_OFFLINE", "1")
    os.environ.setdefault("TRANSFORMERS_OFFLINE", "1")
    tokenizer = AutoTokenizer.from_pretrained(str(GENERATIVE_MODEL_DIR), local_files_only=True)

    model_kwargs = {
        "local_files_only": True,
        "device_map": "auto",
        "torch_dtype": torch.float16,
        "quantization_config": BitsAndBytesConfig(
            load_in_4bit=True,
            bnb_4bit_compute_dtype=torch.float16,
        ),
    }
    model = AutoModelForCausalLM.from_pretrained(str(GENERATIVE_MODEL_DIR), **model_kwargs)
    return pipeline("text-generation", model=model, tokenizer=tokenizer, torch_dtype=torch.float16)


def initialize_chroma(persist_directory):
    persist_directory = Path(persist_directory).resolve()
    persist_directory.mkdir(parents=True, exist_ok=True)
    LOGGER.info("Opening persistent ChromaDB: %s", persist_directory)
    client = chromadb.PersistentClient(path=str(persist_directory))
    try:
        collection = client.get_collection("femis_cases")
        count = collection.count()
        if count > 0:
            return collection
    except Exception:
        collection = None

    return None


def build_citation_prompt(query, context):
    return (
        "Answer only from the FEMIS records provided below. Never invent facts, evidence, "
        "identities, case numbers, or case UUIDs. Cite every factual statement using the "
        "exact [case_id=UUID] marker belonging to its record. If the records are insufficient, "
        "say so explicitly.\n\n"
        f"Question: {query}\n\n"
        f"Retrieved records:\n{'\n\n'.join(context)}"
    )


def generate_rag_response(generator, tokenizer, query, context):
    user_prompt = build_citation_prompt(query, context)
    messages = [{"role": "user", "content": user_prompt}]
    rendered_prompt = tokenizer.apply_chat_template(messages, tokenize=False, add_generation_prompt=True)
    result = generator(
        rendered_prompt,
        max_new_tokens=int(os.environ.get("HF_MAX_NEW_TOKENS", "512")),
        do_sample=False,
        return_full_text=False,
    )
    return result[0]["generated_text"].strip()


def main():
    parser = argparse.ArgumentParser(description="Search indexed FEMIS case records.")
    parser.add_argument("--query", required=True)
    parser.add_argument("--role", required=True)
    parser.add_argument("--user-id", required=True)
    parser.add_argument("--db", required=True)
    parser.add_argument("--persist", default="python-rag/chroma_db")
    args = parser.parse_args()

    try:
        embeddings = initialize_embedding_model()
        collection = initialize_chroma(args.persist)
    except SystemExit:
        raise
    except Exception as error:
        fail("Local search initialization failed while loading embeddings or ChromaDB", error)

    if collection is None:
        try:
            sync_index(args.db, args.persist)
            print(json.dumps({
                "warning": "Chroma index was empty or missing. Auto-syncing case records...",
                "citations": [],
                "answer": "Initializing local search index. Please try your search again in a moment."
            }))
            return
        except Exception as error:
            fail("Automatic Chroma synchronization failed", error)

    try:
        is_postgres = args.db.lower().startswith(("postgresql://", "postgres://"))
        with connect_database(args.db) as connection:
            cursor = connection.cursor()
            if args.role == "OFFICER":
                if is_postgres:
                    cursor.execute("SELECT officer_id::text FROM officers WHERE user_id = %s::uuid", (args.user_id,))
                else:
                    cursor.execute("SELECT officer_id FROM officers WHERE user_id = ?", (args.user_id,))
                officer = cursor.fetchone()
                if not officer:
                    print(json.dumps({"answer": "No assigned cases are available.", "citations": []}))
                    return
                officer_id = str(officer[0])
                if is_postgres:
                    cursor.execute("SELECT case_id::text FROM cases WHERE assigned_officer_id = %s::uuid", (officer_id,))
                else:
                    cursor.execute("SELECT case_id FROM cases WHERE assigned_officer_id = ?", (officer_id,))
            else:
                cursor.execute("SELECT case_id::text FROM cases" if is_postgres else "SELECT case_id FROM cases")
            case_ids = [str(row[0]) for row in cursor.fetchall()]
    except Exception as error:
        fail("Database connection failed; verify PostgreSQL or the SQLite database path", error)

    if not case_ids:
        print(json.dumps({"answer": "No accessible cases are available to search.", "citations": []}))
        return

    try:
        query_vector = embeddings.encode(args.query, normalize_embeddings=True).tolist()
        matches = collection.query(
            query_embeddings=[query_vector],
            n_results=8,
            where={"case_id": {"$in": case_ids}},
        )
    except SystemExit:
        raise
    except Exception as error:
        fail("Local search initialization failed while loading embeddings or ChromaDB", error)

    documents = matches.get("documents", [[]])[0]
    metadatas = matches.get("metadatas", [[]])[0]
    if not documents:
        print(json.dumps({"answer": "No relevant indexed records were found.", "citations": []}))
        return

    citations = []
    seen = set()
    context = []
    for document, metadata in zip(documents, metadatas):
        case_id = str(metadata["case_id"])
        context.append(
            f"[Case {metadata['case_no']} / case ID {case_id} / {metadata['section']} / case_id={case_id}]\n"
            f"{document}"
        )
        key = (case_id, metadata["section"])
        if key not in seen:
            seen.add(key)
            citations.append(
                {
                    "case_id": case_id,
                    "case_no": metadata["case_no"],
                    "section": metadata["section"],
                }
            )

    try:
        validate_local_model(GENERATIVE_MODEL_DIR, "generative")
    except RuntimeError as error:
        context_summary = "\n\n".join(context)
        print(json.dumps({
            "warning": "Generative model is not installed; returning retrieved case records without synthesis.",
            "answer": (
                "Local answer synthesis is unavailable because the generative model is not installed. "
                "The following authorized records were retrieved:\n\n" + context_summary
            ),
            "citations": citations,
            "error": str(error)
        }))
        return

    try:
        generator = initialize_generation_pipeline()
        tokenizer = generator.tokenizer
        answer = generate_rag_response(generator, tokenizer, args.query, context)
    except Exception as error:
        print(json.dumps({
            "warning": "Generative model could not be initialized; returning retrieved case records.",
            "answer": "The following authorized records were retrieved because local synthesis could not start:\n\n" + "\n\n".join(context),
            "citations": citations,
            "error": str(error)
        }))
        return
    print(json.dumps({"answer": answer, "citations": citations}))


if __name__ == "__main__":
    main()

"""Threat-intelligence knowledge base on a local ChromaDB.

Embeddings:
* Gemini embeddings (via LangChain) when a key is configured and mock mode is not forced.
* Otherwise a local, deterministic hashing embedder, so retrieval works offline and in tests.
The two modes use separate collections, so vectors of different dimensions are never mixed.
"""
from __future__ import annotations

import hashlib
import logging
import math
import re
from dataclasses import dataclass
from pathlib import Path

import chromadb
from chromadb import Documents, EmbeddingFunction, Embeddings

from app.config import Settings

logger = logging.getLogger("app.rag")

_TOKEN = re.compile(r"[a-z0-9\.]+")
_STOP = {"the", "a", "an", "and", "or", "of", "to", "in", "on", "for", "is", "are", "was", "were", "by", "with",
         "from", "that", "this", "it", "as", "at", "be", "can", "not", "any"}
DIM = 512


def _tokens(text: str) -> list[str]:
    toks = [t.strip(".") for t in _TOKEN.findall(text.lower())]
    toks = [t[:-1] if len(t) > 4 and t.endswith("s") else t for t in toks if t and t not in _STOP]
    return toks


class HashingEmbedding(EmbeddingFunction[Documents]):
    """Signed feature hashing of unigrams + bigrams, L2-normalised. Deterministic, no downloads."""

    def __init__(self) -> None:
        pass

    def __call__(self, input: Documents) -> Embeddings:
        out = []
        for text in input:
            vec = [0.0] * DIM
            toks = _tokens(text)
            feats = toks + [f"{a}_{b}" for a, b in zip(toks, toks[1:])]
            for f in feats:
                h = int.from_bytes(hashlib.blake2b(f.encode(), digest_size=8).digest(), "big")
                vec[h % DIM] += 1.0 if (h >> 63) & 1 else -1.0
            norm = math.sqrt(sum(v * v for v in vec)) or 1.0
            out.append([v / norm for v in vec])
        return out

    @staticmethod
    def name() -> str:
        return "soc-hashing-embedding"

    def get_config(self) -> dict:
        return {}

    @staticmethod
    def build_from_config(config: dict) -> "HashingEmbedding":
        return HashingEmbedding()


class GeminiEmbedding(EmbeddingFunction[Documents]):
    def __init__(self, api_key: str, model: str) -> None:
        self._api_key, self._model = api_key, model
        self._client = None

    def _emb(self):
        if self._client is None:
            from langchain_google_genai import GoogleGenerativeAIEmbeddings  # lazy: only in Gemini mode

            self._client = GoogleGenerativeAIEmbeddings(model=self._model, google_api_key=self._api_key)
        return self._client

    def __call__(self, input: Documents) -> Embeddings:
        return self._emb().embed_documents(list(input))

    @staticmethod
    def name() -> str:
        return "soc-gemini-embedding"

    def get_config(self) -> dict:
        return {"model": self._model}

    @staticmethod
    def build_from_config(config: dict):  # pragma: no cover
        raise NotImplementedError("Gemini embedding is rebuilt from application settings")


@dataclass
class Chunk:
    id: str
    text: str
    source: str
    title: str
    section: str
    mitre: str


_MITRE = re.compile(r"\b(T\d{4}(?:\.\d{3})?)\b")


def load_chunks(directory: Path) -> list[Chunk]:
    chunks: list[Chunk] = []
    for path in sorted(Path(directory).glob("*.md")):
        text = path.read_text(encoding="utf-8")
        title_m = re.search(r"^#\s+(.+)$", text, re.M)
        title = title_m.group(1).strip() if title_m else path.stem
        mitre = ", ".join(dict.fromkeys(_MITRE.findall(title)))
        parts = re.split(r"^##\s+", text, flags=re.M)[1:]
        for part in parts:
            heading, _, body = part.partition("\n")
            body = body.strip()
            if not body:
                continue
            section = heading.strip()
            chunks.append(Chunk(
                id=f"{path.stem}::{re.sub(r'[^a-z0-9]+', '-', section.lower())}",
                text=f"{title} - {section}\n{body}", source=path.name, title=title, section=section, mitre=mitre,
            ))
    return chunks


class KnowledgeBase:
    def __init__(self, settings: Settings):
        self.settings = settings
        self.mode = settings.analysis_mode
        Path(settings.chroma_dir).mkdir(parents=True, exist_ok=True)
        self.client = chromadb.PersistentClient(path=str(settings.chroma_dir))
        if self.mode == "gemini":
            self._ef = GeminiEmbedding(settings.gemini_api_key.get_secret_value(), settings.gemini_embedding_model)
            self.collection_name = "soc_kb_gemini"
        else:
            self._ef = HashingEmbedding()
            self.collection_name = "soc_kb_local"
        self._collection = None

    def _fingerprint(self, chunks: list[Chunk]) -> str:
        h = hashlib.sha256()
        for c in chunks:
            h.update(c.id.encode())
            h.update(c.text.encode())
        return h.hexdigest()

    def _fall_back_to_local(self, exc: Exception) -> None:
        """Gemini embeddings unreachable (no network / quota / bad key): keep working offline."""
        logger.warning("Gemini embeddings unavailable (%s); using local embeddings.", type(exc).__name__)
        self.mode = "local-fallback"
        self._ef = HashingEmbedding()
        self.collection_name = "soc_kb_local"
        self._collection = None

    def ensure_indexed(self) -> int:
        try:
            return self._ensure_indexed()
        except Exception as exc:
            if self._ef.name() != "soc-gemini-embedding":
                raise
            self._fall_back_to_local(exc)
            return self._ensure_indexed()

    def _ensure_indexed(self) -> int:
        chunks = load_chunks(self.settings.knowledge_base_dir)
        fp = self._fingerprint(chunks)
        col = self.client.get_or_create_collection(
            self.collection_name, embedding_function=self._ef, metadata={"hnsw:space": "cosine"}
        )
        if col.metadata.get("fingerprint") != fp or col.count() != len(chunks):
            self.client.delete_collection(self.collection_name)
            col = self.client.create_collection(
                self.collection_name, embedding_function=self._ef,
                metadata={"hnsw:space": "cosine", "fingerprint": fp},
            )
            if chunks:
                col.add(
                    ids=[c.id for c in chunks], documents=[c.text for c in chunks],
                    metadatas=[{"source": c.source, "title": c.title, "section": c.section, "mitre": c.mitre} for c in chunks],
                )
            logger.info("Indexed %d knowledge-base chunks (%s)", len(chunks), self.mode)
        self._collection = col
        return len(chunks)

    def search(self, query: str, k: int | None = None) -> list[dict]:
        if self._collection is None:
            self.ensure_indexed()
        k = k or self.settings.rag_top_k
        total = self._collection.count()
        if total == 0 or not query.strip():
            return []
        try:
            res = self._collection.query(query_texts=[query], n_results=min(k, total))
        except Exception as exc:
            if self._ef.name() != "soc-gemini-embedding":
                raise
            self._fall_back_to_local(exc)
            self.ensure_indexed()
            return self.search(query, k)
        out = []
        for i, doc in enumerate(res["documents"][0]):
            meta = res["metadatas"][0][i]
            out.append({
                "source": meta["source"], "title": meta["title"], "section": meta["section"], "mitre": meta.get("mitre", ""),
                "score": round(1.0 - float(res["distances"][0][i]), 4),
                "snippet": doc.split("\n", 1)[1][:600] if "\n" in doc else doc[:600],
            })
        return out

    def stats(self) -> dict:
        if self._collection is None:
            self.ensure_indexed()
        files = sorted({c.source for c in load_chunks(self.settings.knowledge_base_dir)})
        return {"mode": self.mode, "embedding": "gemini" if self.mode == "gemini" else "local-hashing",
                "chunks": self._collection.count(), "documents": files}

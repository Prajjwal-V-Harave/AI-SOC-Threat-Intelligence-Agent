import tempfile

from app.rag.knowledge_base import HashingEmbedding, KnowledgeBase, load_chunks
from tests.conftest import make_settings


def test_hashing_embedding_is_deterministic_and_normalised():
    ef = HashingEmbedding()
    a, b = ef(["brute force login"]), ef(["brute force login"])
    assert list(a[0]) == list(b[0])
    assert abs(sum(float(x) ** 2 for x in a[0]) - 1.0) < 1e-6


def test_chunk_loader_reads_sections_and_mitre():
    s = make_settings()
    chunks = load_chunks(s.knowledge_base_dir)
    assert len(chunks) >= 30
    brute = [c for c in chunks if c.source == "credential_access_brute_force.md"]
    assert {c.section for c in brute} >= {"Overview", "Indicators", "Response and containment"}
    assert brute[0].mitre == "T1110"
    assert len({c.id for c in chunks}) == len(chunks)  # unique ids


def test_reindex_is_stable_and_search_ranks_relevant_doc():
    kb = KnowledgeBase(make_settings())
    n = kb.ensure_indexed()
    assert kb.ensure_indexed() == n
    top = kb.search("sudo to root then new account added to Administrators")[0]
    assert top["source"] == "privilege_escalation_account_manipulation.md"
    assert kb.search("   ") == []


def test_gemini_embedding_failure_falls_back_to_local():
    kb = KnowledgeBase(make_settings(gemini_api_key="k"))
    assert kb.mode == "gemini"
    kb.ensure_indexed()  # no network in tests => falls back instead of crashing
    assert kb.mode == "local-fallback"
    assert kb.search("port scan")

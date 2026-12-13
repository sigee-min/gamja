"""Thin LangChain and LlamaIndex VectorStore-style adapters backed by GamjaRagClient."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple
import uuid

from gamja_rag import GamjaRagClient, decode_item


@dataclass
class DocumentHit:
    id: str
    text: str
    score: float
    metadata: Dict[str, Any]
    dense_rank: Optional[int] = None
    sparse_rank: Optional[int] = None


def build_payload_filter(filters: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """Convert flat {field: value} metadata filters or raw PayloadFilter AST into Gamja PayloadFilter."""
    if not filters:
        return None
    raw_ops = {"Eq", "In", "Range", "BoolEq", "TagContainsAny", "And", "Or"}
    if len(filters) == 1 and next(iter(filters.keys())) in raw_ops:
        return filters
    clauses: List[Dict[str, Any]] = []
    for attr, val in filters.items():
        if isinstance(val, bool):
            clauses.append({"BoolEq": {"attribute": attr, "value": val}})
        elif isinstance(val, (list, tuple)):
            if all(isinstance(x, str) for x in val):
                clauses.append({"TagContainsAny": {"attribute": attr, "tags": list(val)}})
            else:
                clauses.append({"In": {"attribute": attr, "values": list(val)}})
        elif isinstance(val, dict) and ("min" in val or "max" in val):
            clauses.append(
                {
                    "Range": {
                        "attribute": attr,
                        "min": val.get("min"),
                        "max": val.get("max"),
                    }
                }
            )
        else:
            clauses.append({"Eq": {"attribute": attr, "value": val}})
    return clauses[0] if len(clauses) == 1 else {"And": clauses}


def _extract_hits(resp: Dict[str, Any]) -> List[DocumentHit]:
    hits: List[DocumentHit] = []
    for raw in resp.get("items", []):
        key = raw.get("key", {})
        pk_attr = key.get("pk", {})
        doc_id = str(pk_attr.get("S") or pk_attr.get("N") or "")
        decoded = decode_item(raw.get("item"))
        text = str(decoded.pop("body", ""))
        decoded.pop("pk", None)
        decoded.pop("emb", None)
        decoded.pop("sv", None)
        decoded.pop("colbert", None)
        hits.append(
            DocumentHit(
                id=doc_id,
                text=text,
                score=float(raw.get("score", 0.0)),
                metadata=decoded,
                dense_rank=raw.get("dense_rank"),
                sparse_rank=raw.get("sparse_rank"),
            )
        )
    return hits


class GamjaLangChainVectorStore:
    """LangChain VectorStore-compatible thin adapter over Gamja Hybrid & MaxSim search."""

    def __init__(
        self,
        client: GamjaRagClient,
        embed_fn: Optional[Callable[[str], List[float]]] = None,
        sparse_fn: Optional[Callable[[str], List[Tuple[int, float]]]] = None,
        multivec_fn: Optional[Callable[[str], List[List[float]]]] = None,
    ) -> None:
        self.client = client
        self.embed_fn = embed_fn
        self.sparse_fn = sparse_fn
        self.multivec_fn = multivec_fn

    def add_texts(
        self,
        texts: Iterable[str],
        metadatas: Optional[List[Dict[str, Any]]] = None,
        ids: Optional[List[str]] = None,
        sparse_vectors: Optional[List[List[Tuple[int, float]]]] = None,
        multi_vectors: Optional[List[List[List[float]]]] = None,
    ) -> List[str]:
        text_list = list(texts)
        doc_ids = ids or [str(uuid.uuid4()) for _ in text_list]
        for idx, text in enumerate(text_list):
            doc_id = doc_ids[idx]
            dense = self.embed_fn(text) if self.embed_fn else None
            sparse = (
                sparse_vectors[idx]
                if sparse_vectors is not None
                else (self.sparse_fn(text) if self.sparse_fn else None)
            )
            multivec = (
                multi_vectors[idx]
                if multi_vectors is not None
                else (self.multivec_fn(text) if self.multivec_fn else None)
            )
            meta = metadatas[idx] if metadatas and idx < len(metadatas) else None
            self.client.put_document(
                doc_id=doc_id,
                text=text,
                dense=dense,
                sparse=sparse,
                multivec=multivec,
                payload=meta,
            )
        return doc_ids

    def similarity_search(
        self,
        query: str,
        k: int = 4,
        filter: Optional[Dict[str, Any]] = None,
    ) -> List[DocumentHit]:
        dense = self.embed_fn(query) if self.embed_fn else None
        resp = self.client.hybrid_search(
            dense=dense,
            text_query=None if dense is not None else query,
            payload_filter=build_payload_filter(filter),
            top_k=k,
        )
        return _extract_hits(resp)

    def hybrid_search(
        self,
        query: str,
        k: int = 4,
        payload_filter: Optional[Dict[str, Any]] = None,
        rrf_k: int = 60,
        sparse_index: str = "bm25_idx",
    ) -> List[DocumentHit]:
        dense = self.embed_fn(query) if self.embed_fn else None
        sparse = self.sparse_fn(query) if self.sparse_fn else None
        resp = self.client.hybrid_search(
            dense=dense,
            text_query=query,
            sparse=sparse,
            sparse_index=sparse_index,
            fusion={"Rrf": {"k": rrf_k}},
            payload_filter=build_payload_filter(payload_filter),
            top_k=k,
        )
        return _extract_hits(resp)

    def maxsim_search(
        self,
        query_vectors: Sequence[Sequence[float]],
        k: int = 4,
        payload_filter: Optional[Dict[str, Any]] = None,
        index_name: str = "colbert_idx",
    ) -> List[DocumentHit]:
        resp = self.client.maxsim_search(
            query_vectors=query_vectors,
            index_name=index_name,
            payload_filter=build_payload_filter(payload_filter),
            top_k=k,
        )
        return _extract_hits(resp)

    def as_retriever(self, k: int = 4, mode: str = "hybrid") -> "_LangChainRetriever":
        return _LangChainRetriever(self, k=k, mode=mode)


class _LangChainRetriever:
    def __init__(self, store: GamjaLangChainVectorStore, k: int, mode: str) -> None:
        self.store = store
        self.k = k
        self.mode = mode

    def invoke(self, query: str, filter: Optional[Dict[str, Any]] = None) -> List[DocumentHit]:
        if self.mode == "dense":
            return self.store.similarity_search(query, k=self.k, filter=filter)
        return self.store.hybrid_search(query, k=self.k, payload_filter=filter)


class GamjaLlamaIndexVectorStore:
    """LlamaIndex VectorStore-style adapter supporting dense, hybrid RRF, and MaxSim queries."""

    stores_text: bool = True

    def __init__(self, client: GamjaRagClient) -> None:
        self.client = client

    def add(self, nodes: Sequence[Dict[str, Any]]) -> List[str]:
        ids: List[str] = []
        for node in nodes:
            node_id = str(node.get("id") or uuid.uuid4())
            self.client.put_document(
                doc_id=node_id,
                text=node.get("text"),
                dense=node.get("embedding"),
                sparse=node.get("sparse_embedding"),
                multivec=node.get("multi_embedding"),
                payload=node.get("metadata"),
            )
            ids.append(node_id)
        return ids

    def delete(self, ref_doc_id: str) -> None:
        self.client._post(
            "/",
            {"TableName": self.client.table, "Key": {"pk": {"S": ref_doc_id}}},
            target="DynamoDB_20120810.DeleteItem",
            service="dynamodb",
        )

    def query(
        self,
        query_embedding: Optional[Sequence[float]] = None,
        query_str: Optional[str] = None,
        sparse_embedding: Optional[Sequence[Tuple[int, float]]] = None,
        similarity_top_k: int = 5,
        filters: Optional[Dict[str, Any]] = None,
    ) -> List[DocumentHit]:
        return self.hybrid_search(
            dense=query_embedding,
            text_query=query_str,
            sparse=sparse_embedding,
            top_k=similarity_top_k,
            payload_filter=filters,
        )

    def hybrid_search(
        self,
        dense: Optional[Sequence[float]] = None,
        text_query: Optional[str] = None,
        sparse: Optional[Sequence[Tuple[int, float]]] = None,
        top_k: int = 5,
        payload_filter: Optional[Dict[str, Any]] = None,
    ) -> List[DocumentHit]:
        resp = self.client.hybrid_search(
            dense=dense,
            text_query=text_query,
            sparse=sparse,
            payload_filter=build_payload_filter(payload_filter),
            top_k=top_k,
        )
        return _extract_hits(resp)

    def maxsim_search(
        self,
        query_vectors: Sequence[Sequence[float]],
        top_k: int = 5,
        payload_filter: Optional[Dict[str, Any]] = None,
        index_name: str = "colbert_idx",
    ) -> List[DocumentHit]:
        resp = self.client.maxsim_search(
            query_vectors=query_vectors,
            index_name=index_name,
            payload_filter=build_payload_filter(payload_filter),
            top_k=top_k,
        )
        return _extract_hits(resp)

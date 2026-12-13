"""Dependency-free stdlib client for Gamja Table + Vector / Hybrid / Multi-Vector RAG."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import hmac
import json
from typing import Any, Dict, List, Optional, Sequence, Tuple
import urllib.error
import urllib.parse
import urllib.request


@dataclass(frozen=True)
class SigV4Credentials:
    access_key: str
    secret_key: str
    region: str = "us-east-1"


def _hmac_sha256(key: bytes, msg: str) -> bytes:
    return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()


def _sign_v4_headers(
    creds: SigV4Credentials,
    method: str,
    url: str,
    service: str,
    headers: Dict[str, str],
    body_bytes: bytes,
) -> Dict[str, str]:
    parsed = urllib.parse.urlsplit(url)
    now = datetime.now(timezone.utc)
    amz_date = now.strftime("%Y%m%dT%H%M%SZ")
    date_stamp = now.strftime("%Y%m%d")
    payload_hash = hashlib.sha256(body_bytes).hexdigest()

    signed_map: Dict[str, str] = {
        "host": parsed.netloc,
        "x-amz-content-sha256": payload_hash,
        "x-amz-date": amz_date,
    }
    for k, v in headers.items():
        lk = k.lower()
        if lk.startswith("x-amz-") or lk == "content-type":
            signed_map[lk] = v.strip()

    sorted_keys = sorted(signed_map.keys())
    canonical_headers = "".join(f"{k}:{signed_map[k]}\n" for k in sorted_keys)
    signed_headers = ";".join(sorted_keys)
    canonical_uri = parsed.path or "/"
    canonical_request = "\n".join(
        [
            method.upper(),
            canonical_uri,
            parsed.query,
            canonical_headers,
            signed_headers,
            payload_hash,
        ]
    )
    scope = f"{date_stamp}/{creds.region}/{service}/aws4_request"
    string_to_sign = "\n".join(
        [
            "AWS4-HMAC-SHA256",
            amz_date,
            scope,
            hashlib.sha256(canonical_request.encode("utf-8")).hexdigest(),
        ]
    )
    k_date = _hmac_sha256(("AWS4" + creds.secret_key).encode("utf-8"), date_stamp)
    k_region = _hmac_sha256(k_date, creds.region)
    k_service = _hmac_sha256(k_region, service)
    k_signing = _hmac_sha256(k_service, "aws4_request")
    signature = hmac.new(k_signing, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()

    out = dict(headers)
    out["X-Amz-Date"] = amz_date
    out["X-Amz-Content-Sha256"] = payload_hash
    out["Authorization"] = (
        f"AWS4-HMAC-SHA256 Credential={creds.access_key}/{scope}, "
        f"SignedHeaders={signed_headers}, Signature={signature}"
    )
    return out


def encode_attr_value(value: Any) -> Dict[str, Any]:
    """Encode a Python scalar/list into DynamoDB JSON 1.0 AttributeValue."""
    if isinstance(value, bool):
        return {"BOOL": value}
    if isinstance(value, (int, float)):
        return {"N": str(value)}
    if isinstance(value, str):
        return {"S": value}
    if isinstance(value, (list, tuple)):
        if all(isinstance(x, str) for x in value):
            return {"SS": list(value)}
        return {"L": [encode_attr_value(x) for x in value]}
    if isinstance(value, dict):
        return {"M": {str(k): encode_attr_value(v) for k, v in value.items()}}
    raise TypeError(f"Unsupported payload value type: {type(value)!r}")


def decode_item(raw_item: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Decode DynamoDB JSON 1.0 AttributeValues back into plain Python values."""
    if not raw_item:
        return {}
    out: Dict[str, Any] = {}
    for k, tagged in raw_item.items():
        if not isinstance(tagged, dict) or len(tagged) != 1:
            out[k] = tagged
            continue
        tag, inner = next(iter(tagged.items()))
        if tag == "S":
            out[k] = inner
        elif tag == "N":
            out[k] = float(inner) if "." in str(inner) else int(inner)
        elif tag == "BOOL":
            out[k] = bool(inner)
        elif tag in ("SS", "V", "SV", "MV"):
            out[k] = inner
        elif tag == "L":
            out[k] = [decode_item({"_": v})["_"] for v in inner]
        elif tag == "M":
            out[k] = decode_item(inner)
        else:
            out[k] = inner
    return out


class GamjaRagClient:
    """Thin stdlib HTTP client for `gamja-gw-table` (:8000)."""

    def __init__(
        self,
        endpoint: str = "http://127.0.0.1:8000",
        table: str = "rag_docs",
        credentials: Optional[SigV4Credentials] = None,
        timeout_seconds: float = 10.0,
    ) -> None:
        self.endpoint = endpoint.rstrip("/")
        self.table = table
        self.credentials = credentials
        self.timeout_seconds = timeout_seconds

    def _post(
        self,
        path: str,
        payload: Dict[str, Any],
        target: Optional[str] = None,
        service: str = "gamjavector",
    ) -> Dict[str, Any]:
        url = f"{self.endpoint}{path}"
        body = json.dumps(payload).encode("utf-8")
        headers: Dict[str, str] = {"Content-Type": "application/json"}
        if target:
            headers["X-Amz-Target"] = target
        if self.credentials is not None:
            headers = _sign_v4_headers(self.credentials, "POST", url, service, headers, body)
        req = urllib.request.Request(url, data=body, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=self.timeout_seconds) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", errors="replace")
            raise RuntimeError(f"Gamja gateway HTTP {exc.code}: {detail}") from exc

    def create_rag_table(
        self,
        dense_dim: int = 384,
        multivec_dim: int = 128,
        table: Optional[str] = None,
        dense_quantization: str = "RABITQ4",
        multivec_compression: str = "RABITQ4",
    ) -> Dict[str, Any]:
        """Create a RAG table with Dense, Sparse (BM25 + SV), Payload, and Multi-Vector indexes."""
        tbl = table or self.table
        return self._post(
            "/",
            {
                "TableName": tbl,
                "AttributeDefinitions": [{"AttributeName": "pk", "AttributeType": "S"}],
                "KeySchema": [{"AttributeName": "pk", "KeyType": "HASH"}],
                "VectorIndexes": [
                    {
                        "IndexName": "dense_idx",
                        "VectorAttribute": "emb",
                        "Dimension": dense_dim,
                        "DistanceMetric": "COSINE",
                        "Quantization": dense_quantization,
                        "Nlist": 16,
                    }
                ],
                "SparseIndexes": [
                    {
                        "IndexName": "bm25_idx",
                        "Attribute": "body",
                        "Metric": "BM25",
                        "K1Millis": 1200,
                        "BMillis": 750,
                        "Tokenizer": "UNICODE_WORD_CJK_2GRAM",
                    },
                    {
                        "IndexName": "splade_idx",
                        "Attribute": "sv",
                        "Metric": "DOT_PRODUCT",
                        "Tokenizer": "PRE_TOKENIZED_SPARSE",
                    },
                ],
                "PayloadIndexes": [
                    {"IndexName": "cat_idx", "Attribute": "category", "FieldType": "KEYWORD"},
                    {"IndexName": "price_idx", "Attribute": "price", "FieldType": "NUMERIC"},
                    {"IndexName": "active_idx", "Attribute": "active", "FieldType": "BOOL"},
                    {"IndexName": "tags_idx", "Attribute": "tags", "FieldType": "TAG_SET"},
                ],
                "MultiVectorIndexes": [
                    {
                        "IndexName": "colbert_idx",
                        "Attribute": "colbert",
                        "Dimensions": multivec_dim,
                        "DistanceMetric": "DOT",
                        "Compression": multivec_compression,
                    }
                ],
            },
            target="DynamoDB_20120810.CreateTable",
            service="dynamodb",
        )

    def put_document(
        self,
        doc_id: str,
        text: Optional[str] = None,
        dense: Optional[Sequence[float]] = None,
        sparse: Optional[Sequence[Tuple[int, float]]] = None,
        multivec: Optional[Sequence[Sequence[float]]] = None,
        payload: Optional[Dict[str, Any]] = None,
        table: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Insert or replace a document item with optional V, SV, MV, and payload fields."""
        item: Dict[str, Any] = {"pk": {"S": doc_id}}
        if text is not None:
            item["body"] = {"S": text}
        if dense is not None:
            item["emb"] = {"V": [float(x) for x in dense]}
        if sparse is not None:
            item["sv"] = {"SV": [[int(tid), float(w)] for tid, w in sparse]}
        if multivec is not None:
            item["colbert"] = {"MV": [[float(x) for x in tok] for tok in multivec]}
        if payload:
            for k, v in payload.items():
                if k not in ("pk", "body", "emb", "sv", "colbert"):
                    item[k] = encode_attr_value(v)
        return self._post(
            "/",
            {"TableName": table or self.table, "Item": item},
            target="DynamoDB_20120810.PutItem",
            service="dynamodb",
        )

    def hybrid_search(
        self,
        dense: Optional[Sequence[float]] = None,
        text_query: Optional[str] = None,
        sparse: Optional[Sequence[Tuple[int, float]]] = None,
        dense_index: str = "dense_idx",
        sparse_index: str = "bm25_idx",
        fusion: Optional[Dict[str, Any]] = None,
        payload_filter: Optional[Dict[str, Any]] = None,
        top_k: int = 10,
        nprobe: Optional[int] = None,
        include_item: bool = True,
        explain: bool = True,
        table: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Run Dense + Sparse (BM25/SV) Hybrid RRF or WeightedLinear search with PayloadFilter."""
        body: Dict[str, Any] = {
            "TableName": table or self.table,
            "Fusion": fusion or {"Rrf": {"k": 60}},
            "TopK": int(top_k),
            "IncludeItem": include_item,
            "Explain": explain,
        }
        if dense is not None:
            body["DenseIndex"] = dense_index
            body["DenseVector"] = [float(x) for x in dense]
        if text_query is not None or sparse is not None:
            body["SparseIndex"] = sparse_index
        if text_query is not None:
            body["TextQuery"] = text_query
        if sparse is not None:
            body["SparseVector"] = [[int(tid), float(w)] for tid, w in sparse]
        if payload_filter is not None:
            body["PayloadFilter"] = payload_filter
        if nprobe is not None:
            body["Nprobe"] = int(nprobe)
        return self._post("/v1/vector/hybrid", body, service="gamjavector")

    def maxsim_search(
        self,
        query_vectors: Sequence[Sequence[float]],
        index_name: str = "colbert_idx",
        payload_filter: Optional[Dict[str, Any]] = None,
        top_k: int = 10,
        include_item: bool = True,
        explain: bool = True,
        table: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Run ColBERT late-interaction MaxSim Multi-Vector search."""
        body: Dict[str, Any] = {
            "TableName": table or self.table,
            "IndexName": index_name,
            "QueryVectors": [[float(x) for x in tok] for tok in query_vectors],
            "TopK": int(top_k),
            "IncludeItem": include_item,
            "Explain": explain,
        }
        if payload_filter is not None:
            body["PayloadFilter"] = payload_filter
        return self._post("/v1/vector/multivec", body, service="gamjavector")

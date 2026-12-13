# Gamja Vector & Hybrid RAG Quickstart

Gamja (`gamja-gw-table` on `:8000`) provides atomic DynamoDB-compatible items (`V` dense, `SV` sparse, `MV` ColBERT multi-vector, and payload attributes) with SPFresh `RaBitQ4 + FastScan32`, BM25 `Block-Max WAND`, Reciprocal Rank Fusion (`RRF`), and cost-based payload Pre-Filter / Post-Filter optimization.

## 5-Line Quickstart (`PUT SV/MV + HybridSearch`)

```python
from gamja_rag import GamjaRagClient

client = GamjaRagClient("http://127.0.0.1:8000", table="rag_docs")
client.put_document("doc-1", text="Rust NVMe SPFresh storage", dense=[0.9, 0.1, 0.0, 0.0], sparse=[[10, 1.4], [42, 0.8]], multivec=[[0.9, 0.1], [0.0, 1.0]], payload={"category": "storage", "active": True})
hits = client.hybrid_search(dense=[0.9, 0.1, 0.0, 0.0], text_query="Rust NVMe", payload_filter={"Eq": {"attribute": "category", "value": "storage"}}, top_k=5)
mv_hits = client.maxsim_search(query_vectors=[[0.9, 0.1], [0.0, 1.0]], top_k=5)
print(hits["items"], mv_hits["items"])
```

---

## 1. Create RAG Table & Ingest (`curl`)

### Create Table with Dense, Sparse (BM25 + SPLADE SV), Payload, and Multi-Vector (`MV`) Indexes

```sh
curl -sS -X POST http://127.0.0.1:8000/ \
  -H 'Content-Type: application/json' \
  -H 'X-Amz-Target: DynamoDB_20120810.CreateTable' \
  -d '{
    "TableName": "rag_docs",
    "AttributeDefinitions": [{"AttributeName": "pk", "AttributeType": "S"}],
    "KeySchema": [{"AttributeName": "pk", "KeyType": "HASH"}],
    "VectorIndexes": [{
      "IndexName": "dense_idx",
      "VectorAttribute": "emb",
      "Dimension": 4,
      "DistanceMetric": "COSINE",
      "Quantization": "RABITQ4",
      "Nlist": 16
    }],
    "SparseIndexes": [
      {
        "IndexName": "bm25_idx",
        "Attribute": "body",
        "Metric": "BM25",
        "K1Millis": 1200,
        "BMillis": 750,
        "Tokenizer": "UNICODE_WORD_CJK_2GRAM"
      },
      {
        "IndexName": "splade_idx",
        "Attribute": "sv",
        "Metric": "DOT_PRODUCT",
        "Tokenizer": "PRE_TOKENIZED_SPARSE"
      }
    ],
    "PayloadIndexes": [
      {"IndexName": "cat_idx", "Attribute": "category", "FieldType": "KEYWORD"},
      {"IndexName": "price_idx", "Attribute": "price", "FieldType": "NUMERIC"},
      {"IndexName": "active_idx", "Attribute": "active", "FieldType": "BOOL"},
      {"IndexName": "tags_idx", "Attribute": "tags", "FieldType": "TAG_SET"}
    ],
    "MultiVectorIndexes": [{
      "IndexName": "colbert_idx",
      "Attribute": "colbert",
      "Dimensions": 2,
      "DistanceMetric": "DOT",
      "Compression": "RABITQ4"
    }]
  }'
```

### Put Document (`V` + `SV` + `MV` + Payload)

```sh
curl -sS -X POST http://127.0.0.1:8000/ \
  -H 'Content-Type: application/json' \
  -H 'X-Amz-Target: DynamoDB_20120810.PutItem' \
  -d '{
    "TableName": "rag_docs",
    "Item": {
      "pk": {"S": "doc-1"},
      "body": {"S": "Rust NVMe SPFresh storage engine"},
      "emb": {"V": [0.9, 0.1, 0.0, 0.0]},
      "sv": {"SV": [[10, 1.4], [42, 0.8]]},
      "colbert": {"MV": [[0.9, 0.1], [0.0, 1.0]]},
      "category": {"S": "storage"},
      "price": {"N": "49"},
      "active": {"BOOL": true},
      "tags": {"SS": ["rust", "nvme"]}
    }
  }'
```

### Hybrid RRF Search & ColBERT `MaxSim` Search

```sh
curl -sS -X POST http://127.0.0.1:8000/v1/vector/hybrid \
  -H 'Content-Type: application/json' \
  -d '{
    "TableName": "rag_docs",
    "DenseIndex": "dense_idx",
    "DenseVector": [0.9, 0.1, 0.0, 0.0],
    "SparseIndex": "bm25_idx",
    "TextQuery": "Rust NVMe",
    "Fusion": {"Rrf": {"k": 60}},
    "PayloadFilter": {"And": [
      {"Eq": {"attribute": "category", "value": "storage"}},
      {"BoolEq": {"attribute": "active", "value": true}}
    ]},
    "TopK": 5,
    "Explain": true
  }'

curl -sS -X POST http://127.0.0.1:8000/v1/vector/multivec \
  -H 'Content-Type: application/json' \
  -d '{
    "TableName": "rag_docs",
    "IndexName": "colbert_idx",
    "QueryVectors": [[0.9, 0.1], [0.0, 1.0]],
    "TopK": 5,
    "Explain": true
  }'
```

---

## 2. Python Client & LangChain / LlamaIndex Adapters

Zero third-party dependencies in [`python/gamja_rag.py`](python/gamja_rag.py) and [`python/adapters.py`](python/adapters.py):

```python
from gamja_rag import GamjaRagClient
from adapters import GamjaLangChainVectorStore, GamjaLlamaIndexVectorStore

client = GamjaRagClient("http://127.0.0.1:8000", table="rag_docs")
lc_store = GamjaLangChainVectorStore(client, embed_fn=my_embed)
lc_store.add_texts(
    ["Gamja SPFresh RaBitQ4 + FastScan32", "ColBERT MaxSim late interaction"],
    metadatas=[{"category": "vector", "active": True}, {"category": "colbert", "active": True}],
)
docs = lc_store.hybrid_search("SPFresh RaBitQ4", payload_filter={"BoolEq": {"attribute": "active", "value": True}}, k=4)

li_store = GamjaLlamaIndexVectorStore(client)
results = li_store.maxsim_search([[0.9, 0.1], [0.0, 1.0]], top_k=4)
```

---

## 3. TypeScript `fetch` Client & LangChain Retriever

See [`ts/gamja_rag.ts`](ts/gamja_rag.ts):

```ts
import { GamjaRagClient, GamjaHybridRetriever } from "./ts/gamja_rag";

const client = new GamjaRagClient({ endpoint: "http://127.0.0.1:8000", tableName: "rag_docs" });
await client.putDocument({ pk: "doc-1", body: "Rust NVMe SPFresh", dense: [0.9, 0.1, 0, 0], sparse: [[10, 1.4]], multivec: [[0.9, 0.1], [0, 1]] });
const retriever = new GamjaHybridRetriever(client, { embedQuery: async () => [0.9, 0.1, 0, 0], topK: 5 });
const relevantDocs = await retriever.getRelevantDocuments("Rust NVMe");
```

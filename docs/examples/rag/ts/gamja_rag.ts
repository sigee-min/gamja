/**
 * Zero-dependency TypeScript fetch client and LangChain-compatible retriever
 * for Gamja Table + Vector / Hybrid RRF / ColBERT MaxSim (`gamja-gw-table`).
 */

export type SparseVector = Array<[number, number]>;
export type MultiVector = number[][];

export type PayloadFilter =
  | { Eq: { attribute: string; value: string | number | boolean } }
  | { In: { attribute: string; values: Array<string | number | boolean> } }
  | { Range: { attribute: string; min?: number; max?: number } }
  | { BoolEq: { attribute: string; value: boolean } }
  | { TagContainsAny: { attribute: string; tags: string[] } }
  | { And: PayloadFilter[] }
  | { Or: PayloadFilter[] };

export type FusionStrategy =
  | { Rrf: { k: number } }
  | { WeightedLinear: { dense_weight: number; sparse_weight: number } };

export interface QueryPlanInfo {
  execution_path:
    | "DenseOnly"
    | "SparseWand"
    | "HybridRrf"
    | "HybridLinear"
    | "PayloadPreFilterExact"
    | "PostFilterIvfBitmap"
    | "MultiVectorMaxSim";
  estimated_candidates: number;
  selectivity_bps: number;
}

export interface GamjaRagConfig {
  endpoint?: string;
  tableName: string;
  headers?: Record<string, string>;
}

export interface PutDocumentInput {
  pk: string;
  body?: string;
  dense?: number[];
  sparse?: SparseVector;
  multivec?: MultiVector;
  payload?: Record<string, string | number | boolean | string[]>;
}

export interface HybridSearchRequest {
  denseIndex?: string;
  denseVector?: number[];
  sparseIndex?: string;
  sparseVector?: SparseVector;
  textQuery?: string;
  fusion?: FusionStrategy;
  payloadFilter?: PayloadFilter;
  topK?: number;
  nprobe?: number;
  includeItem?: boolean;
  explain?: boolean;
}

export interface MultiVectorSearchRequest {
  indexName?: string;
  queryVectors: MultiVector;
  payloadFilter?: PayloadFilter;
  topK?: number;
  includeItem?: boolean;
  explain?: boolean;
}

export interface SearchHit {
  key: Record<string, { S?: string; N?: string }>;
  item?: Record<string, unknown>;
  score: number;
  dense_rank?: number;
  sparse_rank?: number;
}

export interface HybridSearchResponse {
  items: SearchHit[];
  plan?: QueryPlanInfo;
}

export interface MultiVectorSearchResponse {
  items: SearchHit[];
  plan?: QueryPlanInfo;
}

export interface LangChainDocument {
  pageContent: string;
  metadata: Record<string, unknown>;
}

function encodeAttrValue(val: string | number | boolean | string[]): Record<string, unknown> {
  if (typeof val === "boolean") return { BOOL: val };
  if (typeof val === "number") return { N: String(val) };
  if (typeof val === "string") return { S: val };
  return { SS: val };
}

export class GamjaRagClient {
  private readonly endpoint: string;
  private readonly tableName: string;
  private readonly extraHeaders: Record<string, string>;

  constructor(config: GamjaRagConfig) {
    this.endpoint = (config.endpoint ?? "http://127.0.0.1:8000").replace(/\/+$/, "");
    this.tableName = config.tableName;
    this.extraHeaders = config.headers ?? {};
  }

  private async postJson<T>(path: string, body: unknown, target?: string): Promise<T> {
    const headers: Record<string, string> = {
      "Content-Type": "application/json",
      ...this.extraHeaders,
    };
    if (target) {
      headers["X-Amz-Target"] = target;
    }
    const res = await fetch(`${this.endpoint}${path}`, {
      method: "POST",
      headers,
      body: JSON.stringify(body),
    });
    if (!res.ok) {
      const text = await res.text();
      throw new Error(`Gamja gateway HTTP ${res.status}: ${text}`);
    }
    return (await res.json()) as T;
  }

  async putDocument(doc: PutDocumentInput): Promise<unknown> {
    const item: Record<string, unknown> = { pk: { S: doc.pk } };
    if (doc.body !== undefined) item.body = { S: doc.body };
    if (doc.dense !== undefined) item.emb = { V: doc.dense };
    if (doc.sparse !== undefined) item.sv = { SV: doc.sparse };
    if (doc.multivec !== undefined) item.colbert = { MV: doc.multivec };
    if (doc.payload) {
      for (const [k, v] of Object.entries(doc.payload)) {
        if (!["pk", "body", "emb", "sv", "colbert"].includes(k)) {
          item[k] = encodeAttrValue(v);
        }
      }
    }
    return this.postJson(
      "/",
      { TableName: this.tableName, Item: item },
      "DynamoDB_20120810.PutItem",
    );
  }

  async hybridSearch(req: HybridSearchRequest): Promise<HybridSearchResponse> {
    const body: Record<string, unknown> = {
      TableName: this.tableName,
      Fusion: req.fusion ?? { Rrf: { k: 60 } },
      TopK: req.topK ?? 10,
      IncludeItem: req.includeItem ?? true,
      Explain: req.explain ?? true,
    };
    if (req.denseVector) {
      body.DenseIndex = req.denseIndex ?? "dense_idx";
      body.DenseVector = req.denseVector;
    }
    if (req.textQuery !== undefined || req.sparseVector !== undefined) {
      body.SparseIndex = req.sparseIndex ?? "bm25_idx";
    }
    if (req.textQuery !== undefined) body.TextQuery = req.textQuery;
    if (req.sparseVector !== undefined) body.SparseVector = req.sparseVector;
    if (req.payloadFilter !== undefined) body.PayloadFilter = req.payloadFilter;
    if (req.nprobe !== undefined) body.Nprobe = req.nprobe;

    return this.postJson<HybridSearchResponse>("/v1/vector/hybrid", body);
  }

  async multiVectorSearch(req: MultiVectorSearchRequest): Promise<MultiVectorSearchResponse> {
    return this.postJson<MultiVectorSearchResponse>("/v1/vector/multivec", {
      TableName: this.tableName,
      IndexName: req.indexName ?? "colbert_idx",
      QueryVectors: req.queryVectors,
      PayloadFilter: req.payloadFilter,
      TopK: req.topK ?? 10,
      IncludeItem: req.includeItem ?? true,
      Explain: req.explain ?? true,
    });
  }
}

export interface GamjaHybridRetrieverOptions {
  embedQuery?: (query: string) => Promise<number[]>;
  sparseQuery?: (query: string) => Promise<SparseVector>;
  payloadFilter?: PayloadFilter;
  topK?: number;
  rrfK?: number;
}

/** LangChain BaseRetriever-style wrapper executing Hybrid RRF search on Gamja. */
export class GamjaHybridRetriever {
  constructor(
    private readonly client: GamjaRagClient,
    private readonly options: GamjaHybridRetrieverOptions = {},
  ) {}

  async getRelevantDocuments(query: string): Promise<LangChainDocument[]> {
    const denseVector = this.options.embedQuery
      ? await this.options.embedQuery(query)
      : undefined;
    const sparseVector = this.options.sparseQuery
      ? await this.options.sparseQuery(query)
      : undefined;

    const resp = await this.client.hybridSearch({
      denseVector,
      sparseVector,
      textQuery: query,
      fusion: { Rrf: { k: this.options.rrfK ?? 60 } },
      payloadFilter: this.options.payloadFilter,
      topK: this.options.topK ?? 5,
    });

    return resp.items.map((hit) => {
      const item = (hit.item ?? {}) as Record<string, { S?: string; N?: string; BOOL?: boolean }>;
      const pageContent = item.body?.S ?? "";
      return {
        pageContent,
        metadata: {
          pk: hit.key.pk?.S ?? hit.key.pk?.N ?? "",
          score: hit.score,
          dense_rank: hit.dense_rank,
          sparse_rank: hit.sparse_rank,
          plan: resp.plan,
          item: hit.item,
        },
      };
    });
  }

  async invoke(query: string): Promise<LangChainDocument[]> {
    return this.getRelevantDocuments(query);
  }
}

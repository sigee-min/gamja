import Link from "next/link";
import { Command } from "./Command";

const SERVICES = [
  {
    name: "S3",
    text: "Any S3 client works. Here the AWS CLI uploads a folder.",
    command: "aws --endpoint-url https://localhost --ca-bundle ./local-data-ca.crt s3 sync ./imagenet s3://datasets/train/",
    href: "/docs/s3-gpu-mount/",
    guide: "S3 guide",
  },
  {
    name: "Files",
    text: "Mount that same bucket on a Linux host over NFSv4. The files are the objects, not a copy.",
    command: "sudo mount -t nfs4 -o vers=4.0,ro,proto=tcp,port=2049 127.0.0.1:/proj/train-s3 /mnt/gpu/train",
    href: "/docs/s3-gpu-mount/",
    guide: "Mount guide",
  },
  {
    name: "Volumes",
    text: "Raw block volumes for Kubernetes pods. This installs the CSI driver.",
    command: "helm upgrade --install gamja-csi ./tools/deploy/helm/charts/csi \\\n  -n storage --create-namespace -f block-values.yaml",
    href: "https://github.com/sigee-min/gamja/blob/main/tools/deploy/helm/charts/csi/README.md",
    guide: "CSI guide",
  },
  {
    name: "Tables",
    text: "JSON records with transactions, for DynamoDB SDKs. One table can hold keyword and vector indexes too.",
    command: "gamja table vector create docs_index \\\n  --pk pk:string --sk sk:string \\\n  --dense rag_dense_idx:emb:4:cosine:rabitq4:16 \\\n  --sparse rag_bm25_idx:body:bm25:unicode \\\n  --payload p_bucket:bucket:keyword",
    href: "/docs/tables-vector-rag/",
    guide: "Tables guide",
  },
  {
    name: "Vectors",
    text: "Attach a bucket to that table, and each upload is split, embedded and indexed.",
    command: "gamja rag create \\\n  --id docs-hybrid \\\n  --bucket docs \\\n  --table docs_index \\\n  --provider-id offline \\\n  --json",
    href: "/docs/tables-vector-rag/",
    guide: "Vector guide",
  },
] as const;

export function Services() {
  return (
    <section className="services" aria-labelledby="services-title">
      <div className="section wrap">
        <h2 id="services-title">Five ways in, one pool underneath.</h2>
        <dl>
          {SERVICES.map(({ name, text, command, href, guide }) => (
            <div key={name}>
              <dt>{name}</dt>
              <dd>
                <p>{text} <Link href={href} prefetch={false}>{guide}</Link></p>
                <Command>{command}</Command>
              </dd>
            </div>
          ))}
        </dl>
      </div>
    </section>
  );
}

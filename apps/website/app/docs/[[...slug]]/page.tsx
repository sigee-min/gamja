import { notFound } from "next/navigation";
import { DocsBody, DocsDescription, DocsPage, DocsTitle } from "fumadocs-ui/page";
import defaultComponents from "fumadocs-ui/mdx";
import { retrieval } from "../../../lib/retrieval";
import { source } from "../../../lib/source";
import {
  AutoRagPipelineDiagram,
  BenchmarkCompareChart,
  CowBranchDiagram,
  S3GpuMountDiagram,
  SecurityShieldDiagram,
  StoragePlatformOverviewDiagram,
  ZoneTopologyDiagram,
} from "../../components/docs/DocDiagrams";
import { InstallTabs } from "../../components/docs/InstallTabs";
import {
  AutoRagHybridCycle,
  BranchTimeTravelCycle,
  DecisionAiCycle,
  WriteReplicationCycle,
} from "../../components/docs/ArchitectureCycles";

type Props = { params: Promise<{ slug?: string[] }> };
export function generateStaticParams() {
  return source.generateParams();
}

export async function generateMetadata({ params }: Props) {
  const page = source.getPage((await params).slug);
  if (!page) notFound();
  return { title: page.data.title, description: page.data.description };
}

function RetrievalMetric({ workload, field }: {
  workload: keyof typeof retrieval;
  field: keyof (typeof retrieval)[keyof typeof retrieval];
}) {
  const value = retrieval[workload][field];
  if (field === "label") return value;
  return <code>{value.toLocaleString("en-US")}</code>;
}

const docsComponents = {
  RetrievalMetric,
  ...defaultComponents,
  StoragePlatformOverviewDiagram,
  ZoneTopologyDiagram,
  S3GpuMountDiagram,
  AutoRagPipelineDiagram,
  CowBranchDiagram,
  SecurityShieldDiagram,
  BenchmarkCompareChart,
  InstallTabs,
  WriteReplicationCycle,
  BranchTimeTravelCycle,
  AutoRagHybridCycle,
  DecisionAiCycle,
};

export default async function Page({ params }: Props) {
  const page = source.getPage((await params).slug);
  if (!page) notFound();
  const MDX = page.data.body;
  return (
    <DocsPage
      toc={page.data.toc}
      breadcrumb={{ enabled: true }}
      footer={{ enabled: true }}
    >
      <DocsTitle>{page.data.title}</DocsTitle>
      <DocsDescription>{page.data.description}</DocsDescription>
      <DocsBody>
        <MDX components={docsComponents} />
      </DocsBody>
    </DocsPage>
  );
}

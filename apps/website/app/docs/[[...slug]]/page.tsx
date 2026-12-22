import { notFound } from "next/navigation";
import { DocsBody, DocsDescription, DocsPage, DocsTitle } from "fumadocs-ui/page";
import defaultComponents from "fumadocs-ui/mdx";
import { source } from "../../../lib/source";
import {
  AutoRagPipelineDiagram,
  BenchmarkCompareChart,
  RetrievalMetric,
  CowBranchDiagram,
  S3GpuMountDiagram,
  SecurityShieldDiagram,
  StoragePlatformOverviewDiagram,
  ZoneTopologyDiagram,
} from "../../components/docs/DocDiagrams";
import { DocTable } from "../../components/docs/DocTable";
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

const docsComponents = {
  RetrievalMetric,
  ...defaultComponents,
  table: DocTable,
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
    <DocsPage toc={page.data.toc}>
      <DocsTitle>{page.data.title}</DocsTitle>
      <DocsDescription>{page.data.description}</DocsDescription>
      <DocsBody>
        <MDX components={docsComponents} />
      </DocsBody>
    </DocsPage>
  );
}

import { WebsiteMark } from "../components/WebsiteMark";
import type { ReactNode } from "react";
import { DocsLayout } from "fumadocs-ui/layouts/docs";
import { source } from "../../lib/source";

function GamjaDocsBrand() {
  return (
    <span className="inline-flex items-center gap-2 font-semibold tracking-tight">
      <WebsiteMark className="size-4.5" />
      <span>Gamja</span>
    </span>
  );
}

export default function Layout({ children }: { children: ReactNode }) {
  return (
    <DocsLayout
      tree={source.getPageTree()}
      nav={{ title: <GamjaDocsBrand />, url: "/" }}
      links={[
        { text: "Overview", url: "/" },
        { text: "Documentation", url: "/docs/" },
      ]}
    >
      {children}
    </DocsLayout>
  );
}

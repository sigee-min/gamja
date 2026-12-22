import type { ReactNode } from "react";
import { DocsLayout } from "fumadocs-ui/layouts/docs";
import { RootProvider } from "fumadocs-ui/provider/next";
import { source } from "../../lib/source";
import { Brand } from "../components/Brand";
import { ThemeChoice } from "../components/ThemeChoice";

export default function Layout({ children }: { children: ReactNode }) {
  return (
    <RootProvider theme={{ enabled: false }} search={{ options: { type: "static" } }}>
      <DocsLayout
        tree={source.getPageTree()}
        nav={{ title: <Brand />, url: "/" }}
        themeSwitch={{ enabled: false }}
        sidebar={{ footer: <ThemeChoice /> }}
      >
        {children}
      </DocsLayout>
    </RootProvider>
  );
}

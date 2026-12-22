import "./global.css";
import type { Metadata } from "next";
import type { ReactNode } from "react";
import { RootProvider } from "fumadocs-ui/provider/next";

const title = "gamja: storage that branches";
const description =
  "Open source storage for S3 buckets, files, block volumes, tables and vectors in one pool. A branch stores only what you change.";

export const metadata: Metadata = {
  title: { default: title, template: "%s | gamja" },
  description,
  icons: { icon: "/mark.svg" },
  openGraph: { type: "website", siteName: "gamja" },
  twitter: { card: "summary_large_image" },
};

export default function Layout({ children }: { children: ReactNode }) {
  return (
    <html lang="en" suppressHydrationWarning>
      <head>
        {/* The repository does not know the address of the site, so this stays relative to it. */}
        <meta property="og:image" content="/og.png" />
        <meta property="og:image:width" content="1200" />
        <meta property="og:image:height" content="630" />
        <meta property="og:image:alt" content="Storage that branches: the block map of prod beside the map of a branch that shares its blocks." />
      </head>
      <body>
        <RootProvider search={{ enabled: false }} theme={{ hotKey: false }}>
          {children}
        </RootProvider>
      </body>
    </html>
  );
}

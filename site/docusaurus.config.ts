// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0
import type { Config } from "@docusaurus/types";
import type * as Classic from "@docusaurus/preset-classic";

const basePath = process.env.F0_DOCS_BASE_URL || "/";
const config: Config = {
  title: "f0_hpot",
  tagline: "deception platform",
  url: process.env.F0_DOCS_URL || "https://example.com",
  baseUrl: basePath.endsWith("/") ? basePath : basePath + "/",
  i18n: { defaultLocale: "en", locales: ["en"] },
  onBrokenLinks: "throw",
  onBrokenAnchors: "throw",
  markdown: {
    format: "detect",
    mermaid: true,
    hooks: { onBrokenMarkdownLinks: "throw", onBrokenMarkdownImages: "throw" },
  },
  presets: [["classic", {
    docs: {
      path: "../docs",
      routeBasePath: "/",
      sidebarPath: "./sidebars.ts",
      exclude: ["internal/**", "superpowers/**", "testing/**", "HARDENING-LOG.md", "openapi.json"],
    },
    blog: false,
    pages: {},
    theme: { customCss: "./src/css/custom.css" },
  } satisfies Classic.Options]],
  clientModules: ["./src/redirects.js"],
  themes: ["@docusaurus/theme-mermaid", ["@easyops-cn/docusaurus-search-local", {
    docsRouteBasePath: "/", docsDir: "../docs", indexDocs: true, indexPages: false,
    indexBlog: false, language: "en", hashed: "filename",
  }]],
  themeConfig: {
    colorMode: { defaultMode: "dark", disableSwitch: true, respectPrefersColorScheme: false },
    docs: { sidebar: { autoCollapseCategories: true } },
    footer: {
      style: "dark",
      links: [
        { title: "Guides", items: [{ label: "First incident", to: "/first-incident" }, { label: "Architecture", to: "/architecture" }] },
        { title: "Operations", items: [{ label: "Production checklist", to: "/checklist" }, { label: "Troubleshooting", to: "/troubleshooting" }] },
        { title: "Project", items: [{ label: "Contributing", to: "/development" }, { label: "Security policy", href: "https://github.com/ubercylon8/f0_hpot/security/policy" }] },
      ],
    },
    navbar: {
      title: "f0_hpot",
      items: [
        { type: "doc", docId: "index", label: "Guides", position: "left" },
        { type: "doc", docId: "production", label: "Deploy", position: "left" },
        { type: "doc", docId: "reference", label: "API", position: "left" },
        { type: "doc", docId: "SECURITY-OVERVIEW", label: "Security", position: "left" },
        { href: "https://github.com/ubercylon8/f0_hpot", label: "GitHub", position: "right" },
      ],
    },
  } satisfies Classic.ThemeConfig,
};
export default config;

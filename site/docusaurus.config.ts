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
    pages: false,
    theme: { customCss: "./src/css/custom.css" },
  } satisfies Classic.Options]],
  themes: [["@easyops-cn/docusaurus-search-local", {
    docsRouteBasePath: "/", docsDir: "../docs", indexDocs: true, indexPages: false,
    indexBlog: false, language: "en", hashed: "filename",
  }]],
  themeConfig: {
    colorMode: { defaultMode: "dark", disableSwitch: true, respectPrefersColorScheme: false },
    navbar: {
      title: "f0_hpot",
      items: [
        { type: "doc", docId: "index", label: "Guides", position: "left" },
        { href: "https://github.com/ubercylon8/f0_hpot", label: "GitHub", position: "right" },
      ],
    },
  } satisfies Classic.ThemeConfig,
};
export default config;

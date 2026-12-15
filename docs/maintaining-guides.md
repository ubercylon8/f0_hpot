# Maintain the guides

Edit the public guides in `docs/`. The Docusaurus site in `site/` reads them directly. Register new pages in `site/sidebars.ts`.

## Write for one task

Start with the required role and environment. Put warnings before commands. Use numbered steps for procedures, tables for limits and a visible result for each task. Review paragraphs above 100 words for a change of topic or actor. The build check flags these and fails above 150 words.

Use Markdown for guides and MDX for React components. Provide text alongside Mermaid diagrams. Capture screenshots with disposable data and check for identifying details before committing.

## Check navigation and build

Keep previous route indexes. When moving a section, add its previous page and fragment to `site/src/legacy.json` and update source links directly. Keep links relative to the guide so deployments under a subpath work.

```sh
pnpm_config_ignore_scripts=true pnpm --dir site install --frozen-lockfile
pnpm --dir site build
python3 site/check-guides.py
pnpm --dir site serve
```

Test a saved bookmark, search, keyboard navigation and the narrowest supported screen. Check that the visible result matches the guide, including any prerequisites and cleanup.

## Exercise the interface

With the site running, install the root workspace dependencies and make Chromium available to Playwright. Set `CHROMIUM_PATH` to use an existing Chromium executable. Pass the server URL including its base path.

```sh
node scripts/check-docs-ui.mjs http://localhost:3000/
```

The smoke test checks narrow and wide layouts, diagram rendering, keyboard controls and an old installation bookmark.

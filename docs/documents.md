# Documents and files

## `qr_code`

**Artifact:** a printable PNG QR code encoding `<gateway>/<tokenId>/qr`,
plus the URL itself. Optional `filename`.

**Trigger:** scanning the code (or otherwise fetching the encoded URL).
Severity: **high**.

**Plant it:** printed and stuck somewhere physical, or embedded in a slide
deck / PDF / poster — anything a phone camera might scan.

## `word_doc`

**Artifact:** a `.docx` (default `quarterly_report.docx`, or your
`filename`) with a linked image. The drawing uses `r:link` to reference
an external image at `<gateway>/<tokenId>/pixel.gif`.

The API stores the file when you create the token. If an older document
uses `r:embed` for that external image, create a new Word token and replace
the document. Downloading the old token again returns the original file.

**Trigger:** Word resolving that external image when the document is
opened (and remote content isn't blocked). Severity: **high**.

**Plant it:** shared drives, intranets, bait email attachments. Pick a
`filename` that blends into the share it lands in — the generated default
is a placeholder, not camouflage.

## `excel_doc`

**Artifact:** an `.xlsx` (default `figures.xlsx`) with one hyperlinked
cell, external relationship targeting `<gateway>/<tokenId>/pixel.gif`.

**Trigger:** clicking the hyperlink from within Excel. Severity: **high**.

**Plant it:** same bait locations as `word_doc` — this one needs the click,
not just the open.

## `pdf_doc`

**Artifact:** a hand-built PDF (default `confidential_report.pdf`) whose
`/OpenAction` fires a URI action at `<gateway>/<tokenId>/pixel.gif`, with a
link annotation over the visible text pointing at the same URL.

**Trigger:** either the open-action firing when the document is opened, or
the link being clicked — both resolve the same tracking URL. Severity:
**high**. Detection depends on the reader actually honoring open-actions
and remote URI fetches; some viewers strip or sandbox both, so treat this
as the least reliable of the document types.

**Plant it:** anywhere a Word/Excel bait file would go, when a PDF fits the
pretext better.

## `cloned_website`

**Artifact:** a copy of a page you point it at (`target_url`, required),
fetched and stored at creation time, served from
`<gateway>/<tokenId>/site` with an invisible beacon injected into the
markup (the markup itself is left otherwise unmodified).

**Trigger:** loading the cloned page — either the `/site` path itself or a
beaconed request that hits `/pixel.gif` inside it. Severity: **high**.

**Plant it:** phish-test your own users, or watch for link-scrapers picking
up a lookalike of your VPN/SSO portal. The token detail view shows clone
status — re-clone if the source page changed or the fetch failed.

---

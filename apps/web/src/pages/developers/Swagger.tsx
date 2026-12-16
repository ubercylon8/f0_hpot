// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0
import "./reference.css";
import { useEffect, useRef, useState } from "react";
import scriptUrl from "swagger-ui-dist/swagger-ui-bundle.js?url";
import { api } from "../../api.js";

declare global {
  interface Window {
    SwaggerUIBundle?: (options: Record<string, unknown>) => unknown;
  }
}

// This reference opens in a separate document so Swagger's stylesheet and
// React tree do not affect the console. Use only this installation's spec.
export function SwaggerPage() {
  const root = useRef<HTMLDivElement>(null);
  const [error, setError] = useState(false);
  useEffect(() => {
    let live = true;
    const css = document.createElement("style");
    const script = document.createElement("script");
    script.src = scriptUrl;
    const loaded = new Promise<void>((resolve, reject) => {
      script.onload = () => resolve();
      script.onerror = reject;
    });
    document.head.append(css, script);
    Promise.all([loaded, api.contract(), import("swagger-ui-dist/swagger-ui.css?raw")]).then(([, spec, style]) => {
      if (!live || !root.current || !window.SwaggerUIBundle) return;
      // Inline image URLs in upstream CSS violate the console's self-only
      // image policy. Use text affordances for these controls instead.
      css.textContent = style.default.replace(/url\((?:"data:image[^)]*?"|data:image[^)]*)\)/g, "none");
      window.SwaggerUIBundle({
        domNode: root.current, spec, validatorUrl: null, deepLinking: true,
        filter: true, docExpansion: "none", supportedSubmitMethods: [],
        defaultModelsExpandDepth: -1, persistAuthorization: false,
        requestInterceptor: () => { throw new Error("Reference is read-only"); },
      });
    }).catch(() => { if (live) setError(true); });
    return () => { live = false; css.remove(); script.remove(); };
  }, []);
  return <main className="min-h-screen bg-background text-foreground">
    <a className="block bg-surface p-4 text-accent" href="/developers">← Developer & Integrations</a>
    {error && <p role="alert">Could not load the API reference. Reload to try again.</p>}
    <div className="f0-reference overflow-auto" ref={root} />
  </main>;
}

// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0
import { useEffect, useRef, useState } from "react";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle, DialogTrigger } from "@/components/ui/dialog";
import samples from "./email-samples.json";

// Only checked-in sender fixtures enter this component. Use a shadow tree
// for mail-client styling, without frames or changes to the console CSP.
function Message({ sample }: { sample: (typeof samples)[number] }) {
  const host = useRef<HTMLDivElement>(null);
  useEffect(() => {
    const node = host.current;
    if (!node) return;
    const root = node.shadowRoot ?? node.attachShadow({ mode: "open" });
    const doc = new DOMParser().parseFromString(sample.html, "text/html");
    for (const link of doc.links) link.removeAttribute("href");
    const content = document.createElement("div");
    content.style.cssText = doc.body.style.cssText;
    content.append(...Array.from(doc.body.childNodes));
    root.replaceChildren(content);
  }, [sample]);
  return <div className="min-w-0 scheme-light" ref={host} />;
}

export function EmailPreview() {
  const [sample, choose] = useState(samples[0]!);
  const [plain, setPlain] = useState(false);
  return <Dialog>
    <DialogTrigger asChild><Button variant="outline">Preview emails</Button></DialogTrigger>
    <DialogContent className="max-h-[92dvh] max-w-3xl grid-cols-1 overflow-y-auto p-4 sm:p-6">
      <DialogHeader>
        <DialogTitle>Email previews</DialogTitle>
        <DialogDescription>These examples use fictional data and the default subject prefix. Previewing sends nothing. Links are inactive.</DialogDescription>
      </DialogHeader>
      <div className="flex flex-wrap items-end justify-between gap-3">
        <label className="grid min-w-0 gap-1 text-sm">Notification
          <select className="min-h-11 rounded-md border border-border bg-background px-3"
            value={sample.name} onChange={e => choose(samples[e.target.selectedIndex]!)}>
            {samples.map(s => <option key={s.name}>{s.name}</option>)}
          </select>
        </label>
        <div className="flex" role="group" aria-label="Email format">
          {["HTML", "Plain text"].map((label, i) => <Button key={label} className="min-h-11"
            aria-pressed={plain === Boolean(i)} variant={plain === Boolean(i) ? "outline" : "ghost"}
            onClick={() => setPlain(Boolean(i))}>{label}</Button>)}
        </div>
      </div>
      <div className="min-w-0">
        <p className="border-b border-border bg-raised p-3 text-sm wrap-anywhere" aria-live="polite">{sample.subject}</p>
        {plain ? <pre className="whitespace-pre-wrap bg-background p-4 text-sm wrap-anywhere">{sample.text}</pre>
          : <Message sample={sample} />}
      </div>
    </DialogContent>
  </Dialog>;
}

// SPDX-License-Identifier: Apache-2.0
import React, {useState} from "react";
import spec from "../../docs/openapi.json";

const operations = Object.entries(spec.paths).flatMap(([path, item]) =>
  Object.entries(item).map(([method, op]) => ({path, method: method.toUpperCase(), op}))
);

function Entry({title, value, id}) {
  const [open, setOpen] = useState(false);
  return <details id={id} onToggle={event => setOpen(event.currentTarget.open)}>
    <summary>{title}</summary>
    {open && <pre>{JSON.stringify(value, null, 2)}</pre>}
  </details>;
}

export default function Reference() {
  const [query, change] = useState("");
  const matches = text => text.toLowerCase().includes(query.trim().toLowerCase());
  const rows = operations.filter(({method, path, op}) =>
    matches([method, path, op.operationId, op.summary, ...op.tags].join(" ")));
  return <div className="contract">
    <label>Filter operations
      <input type="search" value={query} placeholder="GET /api/v1/tokens" onChange={e => change(e.target.value)}/>
    </label>
    <p role="status">{rows.length} of {operations.length} operations · OpenAPI {spec.openapi}</p>
    {rows.map(({method, path, op}) =>
      <Entry key={op.operationId} id={op.operationId} value={op}
        title={<><code>{method} {path}</code><br/>{op.summary}</>}/>)}
    <h2 id="schemas">Schemas</h2>
    {Object.entries(spec.components.schemas).map(([name, schema]) =>
      <Entry key={name} id={name} title={name} value={schema}/>)}
  </div>;
}

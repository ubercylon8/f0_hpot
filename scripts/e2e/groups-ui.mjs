/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * f0_hpot e2e: the Agents page's Groups tab, against fake agents driven over
 * HTTP (lib.mjs). A group is made and given an ssh and an smb sensor in its
 * editor; two agents added from the Add agents dialog each receive both rows
 * on their next heartbeat; a change to the smb sensor keeps the ssh row's id;
 * an agent whose own sensor a member add or a group save would clash with is
 * refused, listed with its reason, and nothing changes; a viewer sees no
 * control that writes; a member is removed (its own sensors stay); a group
 * with members is not deleted, and the emptied one is.
 *
 * Needs the demo stack running and seeded (AGENTS.md) and F0_E2E_KEY.
 *
 *   F0_E2E_KEY=f0k_... node scripts/e2e/groups-ui.mjs
 */
import {
  API,
  CONSOLE,
  KEY,
  agentBeat,
  apiJson,
  count429,
  createKey,
  enrollAgent,
  launchBrowser,
  loginPage,
  makeReporter,
  requireKey,
  saveSensors,
  sensorsVersionOf,
  uniqueHostname,
  waitForRateBudget,
} from "./lib.mjs";

requireKey();
await waitForRateBudget();
const { report, summarize } = makeReporter();

const RUN = Date.now().toString(36);
const GROUP = `e2e web tier ${RUN}`;
/** The profile's ports: none an agent of this suite uses on its own, but D's smb. */
const SSH_PORT = 22022;
const SMB_PORT = 14451;

// The API's 429 answers to the console: a check during which the console was
// refused fails, whatever it checks (see agents-ui.mjs).
const refused = [];
const watch429 = (context) => refused.push(count429(context));
const total429 = () => refused.reduce((sum, n) => sum + n(), 0);

async function check(name, fn) {
  const before = total429();
  let failure = null;
  try {
    await fn();
  } catch (err) {
    failure = err instanceof Error ? err.message : String(err);
  }
  const limited = total429() - before;
  const note = limited > 0 ? `the API answered the console 429 (rate limit) ${limited} time(s) during this check` : "";
  if (failure === null && limited === 0) report(name, true);
  else report(name, false, [failure, note].filter(Boolean).join("; "));
}

// Fake agents: A and B join the group; C has its own ssh on 2222 (the ssh
// default); D its own smb on the profile's smb port.
const A_HOST = uniqueHostname("e2e-grp-a");
const B_HOST = uniqueHostname("e2e-grp-b");
const C_HOST = uniqueHostname("e2e-grp-own-ssh");
const D_HOST = uniqueHostname("e2e-grp-own-smb");
const a = await enrollAgent(A_HOST);
const b = await enrollAgent(B_HOST);
const c = await enrollAgent(C_HOST);
const d = await enrollAgent(D_HOST);
await saveSensors(c.agentId, [{ kind: "ssh", enabled: true, config: {} }]);
await saveSensors(d.agentId, [{ kind: "smb", enabled: true, config: { port: SMB_PORT, share: "Own" } }]);

/** The sensors a heartbeat delivers to `agent`, by kind (one each here). */
async function delivered(agent) {
  const { sensors } = await agentBeat(agent);
  return Object.fromEntries(sensors.map((s) => [s.kind, s]));
}

/** The group as the API holds it, or null when it is gone. */
async function groupNow(id) {
  const res = await fetch(`${API}/api/v1/agent-groups/${id}`, { headers: { authorization: `Bearer ${KEY}` } });
  if (res.status === 404) return null;
  if (!res.ok) throw new Error(`GET the group: ${res.status}`);
  return res.json();
}

const browser = await launchBrowser();
const page = await loginPage(browser);
watch429(page.context());
let groupId = null;
let viewer = null;
/** The ids of the rows A's heartbeat gave it after it joined. */
const rowsOfA = {};

const groupView = page.getByTestId("agent-group");
const members = groupView.getByTestId("group-member");
const editGroup = () => groupView.getByRole("button", { name: "edit group", exact: true }).click();
const saveGroup = () => groupView.getByRole("button", { name: "save group", exact: true }).click();
/** The console's save of the group (PUT /agent-groups/<id>). */
const groupPut = (req) => req.method() === "PUT" && new URL(req.url()).pathname === `/api/v1/agent-groups/${groupId}`;

try {
  await check("a group is made in the dialog, then given an ssh and an smb sensor in its editor, from its version", async () => {
    await page.goto(`${CONSOLE}/agents?tab=groups`);
    await page.getByTestId("agent-groups").waitFor();
    await page.getByRole("button", { name: "New group", exact: true }).click();
    const dialog = page.getByRole("dialog");
    await dialog.getByText("A group carries sensors only. Planted files, breadcrumbs, deployments and winlog stay on each agent.").waitFor();
    await dialog.getByLabel("Name", { exact: true }).fill(GROUP);
    await dialog.getByLabel("Description", { exact: true }).fill(`e2e ${RUN}`);
    await dialog.getByRole("button", { name: "Create group", exact: true }).click();
    await page.getByText("Group created: add its sensors and members").waitFor();
    await groupView.getByText(GROUP, { exact: true }).first().waitFor();
    groupId = new URL(page.url()).searchParams.get("group");
    if (!groupId || new URL(page.url()).searchParams.get("tab") !== "groups") throw new Error(`the address is ${page.url()}`);
    await groupView.getByText("No sensors in this profile.").waitFor();

    await editGroup();
    await groupView.getByRole("button", { name: "+ add sensor", exact: true }).click();
    // A group offers the kinds that listen or watch: no planted file, no winlog.
    const offered = await groupView.getByRole("combobox", { name: "sensor 1 kind" }).locator("option").allTextContents();
    if (JSON.stringify(offered.map((o) => o.trim())) !== JSON.stringify(["ssh", "http_login", "smb", "rdp", "file_watch"])) {
      throw new Error(`the kinds offered: ${JSON.stringify(offered)}`);
    }
    await groupView.getByRole("combobox", { name: "sensor 1 kind" }).selectOption("ssh");
    await groupView.getByRole("textbox", { name: "sensor 1 port", exact: true }).fill(String(SSH_PORT));
    await groupView.getByRole("button", { name: "+ add sensor", exact: true }).click();
    await groupView.getByRole("combobox", { name: "sensor 2 kind" }).selectOption("smb");
    await groupView.getByRole("textbox", { name: "sensor 2 port", exact: true }).fill(String(SMB_PORT));
    await groupView.getByRole("textbox", { name: "sensor 2 share name", exact: true }).fill("Finance");
    const put = page.waitForRequest(groupPut);
    await saveGroup();
    const sent = (await put).postDataJSON();
    if (sent.version !== 1 || sent.name !== GROUP) throw new Error(`the save sent version ${sent.version}, name ${JSON.stringify(sent.name)}`);
    await page.getByText("Group saved: no member's sensors changed").waitFor();
    const g = (await groupNow(groupId))?.group;
    const profile = g?.sensors.map((s) => [s.kind, s.config.port]);
    if (JSON.stringify(profile) !== JSON.stringify([["ssh", SSH_PORT], ["smb", SMB_PORT]]) || g?.version !== 2) {
      throw new Error(`the profile is ${JSON.stringify(profile)} at version ${g?.version}`);
    }
    // Shown read-only, with what a group does not carry.
    await groupView.getByTestId("group-carries-sensors-only").waitFor();
    await groupView.getByText(`port ${SMB_PORT} · share Finance`).waitFor();
  });

  await check("two agents added from the Add agents dialog each get both rows on their next heartbeat", async () => {
    if (!groupId) throw new Error("no group: the first check failed");
    await groupView.getByRole("button", { name: "Add agents", exact: true }).click();
    const dialog = page.getByRole("dialog");
    const filter = dialog.getByRole("textbox", { name: "filter agents by host name" });
    for (const host of [A_HOST, B_HOST]) {
      await filter.fill(host);
      await dialog.locator("label", { hasText: host }).getByRole("checkbox").check();
    }
    await dialog.getByRole("button", { name: "Add 2 agents", exact: true }).click();
    await page.getByText("2 agents added: the group's sensors run there from the next heartbeat").waitFor();
    for (const host of [A_HOST, B_HOST]) await members.filter({ hasText: host }).waitFor();
    for (const [agent, host] of [[a, A_HOST], [b, B_HOST]]) {
      const got = await delivered(agent);
      if (got.ssh?.config?.port !== SSH_PORT || got.smb?.config?.port !== SMB_PORT || got.smb?.config?.share !== "Finance") {
        throw new Error(`${host}'s heartbeat delivered ${JSON.stringify(Object.values(got).map((s) => [s.kind, s.config?.port]))}`);
      }
      if (agent === a) Object.assign(rowsOfA, { ssh: got.ssh.id, smb: got.smb.id });
    }
    if (!rowsOfA.ssh || !rowsOfA.smb) throw new Error("the delivered rows carry no ids");
  });

  await check("a change to the group's smb sensor keeps the ssh row's id (and the smb row's) in the next heartbeat", async () => {
    await editGroup();
    await groupView.getByRole("textbox", { name: "sensor 2 share name", exact: true }).fill("Finance2");
    await saveGroup();
    await page.getByText("Group saved: 2 members pick up the change on the next heartbeat").waitFor();
    const got = await delivered(a);
    if (got.ssh?.id !== rowsOfA.ssh) throw new Error(`the ssh row's id changed: ${rowsOfA.ssh} → ${got.ssh?.id}`);
    if (got.smb?.id !== rowsOfA.smb || got.smb?.config?.share !== "Finance2") {
      throw new Error(`the smb row: ${got.smb?.id} (was ${rowsOfA.smb}), share ${JSON.stringify(got.smb?.config?.share)}`);
    }
  });

  await check("an agent whose own smb uses the profile's port is not added: listed with its reason, nothing added", async () => {
    const version = await sensorsVersionOf(d.agentId);
    await groupView.getByRole("button", { name: "Add agents", exact: true }).click();
    const dialog = page.getByRole("dialog");
    await dialog.getByRole("textbox", { name: "filter agents by host name" }).fill(D_HOST);
    const box = dialog.locator("label", { hasText: D_HOST }).getByRole("checkbox");
    await box.check();
    await dialog.getByRole("button", { name: "Add 1 agent", exact: true }).click();
    const note = dialog.getByTestId("member-refused");
    await note.getByText("Not added: 1 member(s) would break a rule; nothing was changed", { exact: true }).waitFor();
    const line = note.getByRole("listitem").filter({ hasText: D_HOST });
    await line.filter({ hasText: `both listen on port ${SMB_PORT}` }).waitFor();
    if (!(await box.isChecked())) throw new Error("the choice was not kept");
    await page.keyboard.press("Escape");
    const listed = (await apiJson("/api/v1/agents?view=summary")).find((x) => x.id === d.agentId);
    if (listed?.groupId !== null || listed.sensorsVersion !== version) throw new Error(`D after the refusal: ${JSON.stringify(listed)}`);
    if ((await groupNow(groupId))?.members.length !== 2) throw new Error("the group's members changed");
  });

  await check("a group save a member's own sensor would clash with is refused, naming the member; nothing changes", async () => {
    // C joins: its own ssh on 2222 beside the profile's on 22022.
    await apiJson(`/api/v1/agent-groups/${groupId}/members`, { method: "POST", body: JSON.stringify({ agentIds: [c.agentId] }) });
    await page.reload();
    await members.filter({ hasText: C_HOST }).waitFor();
    const before = (await groupNow(groupId)).group.version;
    const cVersion = await sensorsVersionOf(c.agentId);
    await editGroup();
    // A blank port is the ssh default, 2222: C's own.
    const port = groupView.getByRole("textbox", { name: "sensor 1 port", exact: true });
    await port.fill("");
    await saveGroup();
    const note = groupView.getByTestId("member-refused");
    await note.getByText("Not saved: 1 member(s) would break a rule; nothing was changed", { exact: true }).waitFor();
    const line = note.getByRole("listitem").filter({ hasText: C_HOST });
    await line.filter({ hasText: "both listen on port 2222" }).waitFor();
    if ((await port.inputValue()) !== "") throw new Error("the typed port was not kept");
    const after = await groupNow(groupId);
    if (after.group.version !== before || after.group.sensors[0]?.config.port !== SSH_PORT) {
      throw new Error(`the group changed: version ${after.group.version} (was ${before}), ssh port ${after.group.sensors[0]?.config.port}`);
    }
    if ((await sensorsVersionOf(c.agentId)) !== cVersion) throw new Error("C's sensors changed");
    if ((await delivered(a)).ssh?.config?.port !== SSH_PORT) throw new Error("A's ssh row changed");
    await groupView.getByRole("button", { name: "close editor", exact: true }).click();
  });

  await check("a viewer sees the groups and their members, and no control that writes", async () => {
    viewer = await createKey("viewer", `e2e-groups-viewer-${RUN}`);
    const vp = await loginPage(browser, viewer.key);
    watch429(vp.context());
    try {
      await vp.goto(`${CONSOLE}/agents?tab=groups`);
      await vp.getByTestId("agent-group-row").filter({ hasText: GROUP }).waitFor();
      if ((await vp.getByRole("button", { name: "New group" }).count()) !== 0) throw new Error("a viewer is offered New group");
      await vp.goto(`${CONSOLE}/agents?tab=groups&group=${groupId}`);
      const view = vp.getByTestId("agent-group");
      await view.getByTestId("group-member").filter({ hasText: A_HOST }).waitFor();
      for (const name of ["edit group", "Add agents", "Remove", "Delete group"]) {
        if ((await view.getByRole("button", { name, exact: true }).count()) !== 0) throw new Error(`a viewer is offered "${name}"`);
      }
    } finally {
      await vp.context().close();
    }
  });

  await check("a removed member loses the group's rows on its next heartbeat; its own stay", async () => {
    await page.reload();
    const row = members.filter({ hasText: C_HOST });
    await row.getByRole("button", { name: "Remove", exact: true }).click();
    await row.getByRole("button", { name: "confirm remove", exact: true }).click();
    await page.getByText(`${C_HOST} removed from the group: its group sensors stop on its next heartbeat`, { exact: true }).waitFor();
    await row.waitFor({ state: "detached" });
    const { sensors } = await agentBeat(c);
    const got = sensors.map((s) => [s.kind, s.config?.port ?? null]);
    if (JSON.stringify(got) !== JSON.stringify([["ssh", null]])) throw new Error(`C's heartbeat delivered ${JSON.stringify(got)}, want its own ssh only`);
  });

  await check("a group with members is not deleted; emptied, it is", async () => {
    const del = groupView.getByRole("button", { name: "Delete group", exact: true });
    if (!(await del.isDisabled())) throw new Error("Delete group is enabled with members");
    await groupView.getByText("Remove its members first: a group with members is not deleted", { exact: false }).waitFor();
    const refusedDelete = await fetch(`${API}/api/v1/agent-groups/${groupId}`, { method: "DELETE", headers: { authorization: `Bearer ${KEY}` } });
    const body = await refusedDelete.json().catch(() => ({}));
    if (refusedDelete.status !== 409 || body.error !== "group_not_empty") throw new Error(`the API's delete answered ${refusedDelete.status} ${body.error}`);
    for (const host of [A_HOST, B_HOST]) {
      const row = members.filter({ hasText: host });
      await row.getByRole("button", { name: "Remove", exact: true }).click();
      await row.getByRole("button", { name: "confirm remove", exact: true }).click();
      await row.waitFor({ state: "detached" });
    }
    await groupView.getByText("No members.").waitFor();
    await del.click();
    await groupView.getByRole("button", { name: "confirm — delete this group and its profile", exact: true }).click();
    await page.getByText("Group deleted", { exact: true }).waitFor();
    await page.getByTestId("agent-groups").waitFor();
    if ((await page.getByTestId("agent-group-row").filter({ hasText: GROUP }).count()) !== 0) throw new Error("the group is still listed");
    if ((await groupNow(groupId)) !== null) throw new Error("the API still has the group");
    if ((await delivered(a)).ssh) throw new Error("A still runs the deleted group's ssh");
    groupId = null;
  });
} finally {
  await browser.close();
  for (const agent of [a, b, c, d]) await apiJson(`/api/v1/agents/${agent.agentId}`, { method: "DELETE" }).catch(() => {});
  if (groupId) await apiJson(`/api/v1/agent-groups/${groupId}`, { method: "DELETE" }).catch(() => {});
  if (viewer) await apiJson(`/api/v1/auth/keys/${viewer.id}`, { method: "DELETE" }).catch(() => {});
}

if (summarize("group UI checks") > 0) process.exit(1);

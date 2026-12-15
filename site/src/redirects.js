// SPDX-License-Identifier: Apache-2.0
import legacy from "./legacy.json";

// The old guide pages remain as indexes. Follow bookmarks to moved sections.
export function onRouteDidUpdate({ location }) {
  const path = location.pathname.replace(/\/$/, "");
  const lastSlash = path.lastIndexOf("/");
  const target = legacy[path.slice(lastSlash + 1) + location.hash];
  if (target) window.location.replace(path.slice(0, lastSlash + 1) + target);
}

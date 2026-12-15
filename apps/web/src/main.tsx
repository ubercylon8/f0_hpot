// First: zod's CSP setting must be in place before any schema is built.
import "./zod-csp.js";
import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { takeSignInNotice } from "./lib/sign-in-notice";
import App from "./App.js";
import "./index.css";

const notice = takeSignInNotice(window.location, window.history);
createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <App initialNotice={notice} />
  </StrictMode>,
);

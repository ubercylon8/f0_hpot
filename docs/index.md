---
slug: /introduction
---

# Introduction

f0_hpot is a self-hosted deception platform. Plant canarytokens that phone
home when touched and run emulated honeypots on endpoints you control.

An agentless token can be a pixel in a document or a hostname in a config
file. The artifact itself is the sensor. A public gateway catches the
reach-back and the API checks it against the token's rules.

Endpoint agents run emulated services and local detectors. A breadcrumb
on one host can point to a honeypot on another. When someone uses its
credential, the incident names the host it was taken from.

![Dashboard with incident trends, severity and fleet status](img/console-dashboard.png)

## Where to start

[Start a disposable demo](quick-start.md) or [explore the architecture](architecture.md).

| I want to | Start here |
|---|---|
| Assess readiness for a real network | [Guided pilot](pilot.md) |
| Plan an organization-wide rollout | [Deployment guide](enterprise-deployment.md) |
| Preview placements and schedule retirement | [First campaign](coverage.md#first-campaign) |
| Compare discovery, tool calls and link requests | [AI client validation](client-evidence.md) |
| Try a local installation or prepare a server | [Install](INSTALL.md) |
| Check, back up, restore or upgrade an installation | [Operations](OPERATIONS.md) |
| Explore the console and investigate an incident | [User guide](USER-GUIDE.md) |
| Choose a decoy and understand what triggers it | [Token types](TOKEN-TYPES.md) |
| Enroll hosts and deploy sensors | [Agents](AGENT-GUIDE.md) |
| Route alerts to the right team | [Alerting](ALERTING.md) |
| Sign in through an identity provider | [Single sign-on](SSO.md) |
| Review trust boundaries and known limits | [Security](SECURITY-OVERVIEW.md) |
| Size a deployment | [Performance](PERFORMANCE.md) |
| Authenticate a script and choose a role | [API](API.md) |

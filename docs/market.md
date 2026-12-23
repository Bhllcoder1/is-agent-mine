# Market: who needs is-agent-mine?

Links were opened on 23 December 2026. Sentences marked "our view" are conclusions, not facts from a source.

## Short answer
- API owners do want to know which calls come from AI agents. Several already label them.
- **The evidence of demand for per-request signing is weak.** We found no API owner who asks for it.
- Most teams can get the same label with a `kind` column on their API keys. Signing adds a little more (our view).
- The need is still an assumption. We plan ten interviews to test it.

## Who has the problem
**API owners whose own command line tool or SDK is run by coding agents.** They want to see agent traffic:
- [Hugging Face](https://huggingface.co/blog/hf-cli-for-agents) adds the agent name to the User-Agent of its Hub requests.
- [Prolific](https://pkg.go.dev/github.com/prolific-oss/cli@v1.2.1/agentenv) does the same in its command line tool.
- [GitLab](https://gitlab.com/gitlab-org/cli/-/work_items/8318) already labels some agents and has an issue to label more.
- [Runpod](https://github.com/runpod/runpod-python/pull/519) and [GitHub CLI](https://github.com/cli/cli/blob/trunk/api/http_client.go)
  have similar code.

**Products where an agent works with a person's account.** Their users ask for a separate agent identity:
- [WordPress](https://github.com/WordPress/ai/issues/923): the owner of a site cannot tell a user from an agent.
- [pREST](https://github.com/prest/prest/issues/1065): agents share credentials with people, so nobody knows who wrote what.
- [CAIPE](https://github.com/caipe-io/ai-platform-engineering/issues/3112): wants to separate a user, a program, and a
  program that acts for a user.

**AI vendors with a different but related problem:** another tool uses the login of their own client.
[Anthropic](https://venturebeat.com/technology/anthropic-cracks-down-on-unauthorized-claude-usage-by-third-party-harnesses)
blocked this, and [Google](https://geminicli.com/docs/resources/tos-privacy) forbids it for Gemini CLI. This project does
not solve that problem. A valid user credential in the wrong tool is still reported as `user`.

## How companies solve it today
| Method | Example | Weak point |
|---|---|---|
| Label in a header | The tools above | The client controls it, as a [Streamlit issue](https://github.com/streamlit/streamlit/issues/18479) says |
| Label sent by the client, used for reports | [GitHub Copilot metrics](https://blog.github.com/changelog/2026-10-23-usage-metrics-api-adds-usage-from-tools-like-opencode/) | GitHub says that it is not a verified identity |
| Separate keys for people and programs | [Anthropic](https://platform.claude.com/docs/en/manage-claude/api-keys), [OpenAI](https://developers.openai.com/api/docs/guides/api-keys.md) | An agent can still use a person's key (our view) |
| Tokens that name the agent | [Auth0](https://auth0.com/docs/ai-agents-mcp/agents-as-principal/agent-identity-in-tokens.md), [WorkOS](https://workos.com/docs/authkit/agent-blueprints.md) | Needs an identity provider (our view) |

## Alternatives, and when to choose them
| Your situation | Choose this instead |
|---|---|
| You only need the label | A `kind` and an `owner` column on your API keys. [One author](https://tianpan.co/blog/2026/04/27/agent-traffic-not-human-api-two-species) calls a typed credential the cheapest way |
| You only need statistics, and a false label does no harm | An agent name in the User-Agent |
| You have an identity provider, or you need login and consent | Auth0 (Early Access) or WorkOS (must be enabled for you), linked above |
| The same, but self-hosted | [Keycloak 26.8](https://skycloak.io/blog/keycloak-26-8-token-exchange-delegation-ai-agents/). Delegation is a preview and is off by default |
| You already run an API gateway | HMAC plugin of [Kong](https://developer.konghq.com/plugins/hmac-auth/) or [APISIX](https://apisix.apache.org/docs/apisix/plugins/hmac-auth/), with one consumer for each client |
| You want a standard format | [http-message-signatures](https://pypi.org/project/http-message-signatures/) (RFC 9421, Python). You add the client table and the check for repeated requests |
| You want rules for what an agent may do | [OpenLeash](https://github.com/openleash/openleash), self-hosted |
| You run a website and want to recognise other companies' bots | [Web Bot Auth](https://datatracker.ietf.org/wg/webbotauth/about/). It does not cover HTTP APIs |
| You need proof of an unmodified mobile app | Platform attestation, for example [Play Integrity](https://developer.android.com/google/play/integrity/overview) on Android |

## What is different here
**This is a small self-hosted bundle, not a new capability.** Each part exists elsewhere. The bundle has:
- a user or agent label and an owner, which are part of the key, so the server needs no list of client keys
- a signature over the method, path, query, body and chosen fields
- a check that rejects repeated requests. Kong and APISIX document a time window, but no one-time number
- an observe mode, stores for one or many servers, and clients in Python, JavaScript, Go and Java

It fits a team that has its own API and clients, but no gateway and no identity provider (our view).

**What is worse here:**
- It has its own format, not RFC 9421.
- Server and client share secrets. [RFC 9421](https://www.rfc-editor.org/rfc/rfc9421.html) (section 7.3.3) prefers public
  keys where possible, because a stolen server key can also sign.
- Credentials do not expire by themselves.
- It has had no independent security review, and we know of no company that uses it.

## What the evidence does not show
- **That anyone wants signed requests.** The labels above are for attribution. The issues above ask for agent accounts,
  a verified identity or a value set by the server.
- **That a false label costs money.** We found no such case.
- **How many companies have the problem.** We searched for examples, so they do not show a market share.
- **That surveys prove demand.** In [one survey](https://cloudsecurityalliance.org/articles/more-than-two-thirds-of-organizations-cannot-clearly-distinguish-ai-agent-from-human-actions),
  68% of 228 people said that they cannot clearly tell agent activity from human activity. Aembit paid for it, and
  [Aembit sells](https://aembit.io/pricing/) agent identity products. The survey is not about signing.
- **That everyone sees a problem.** [One developer](https://news.ycombinator.com/item?id=45571337) says that the real
  question is who the user is and what is allowed.

## Best next idea: the user gives their agent its own credential
Companies mostly want to notice an agent that uses the **user's own credential**. Today this project reports that agent as
`user`. A better flow is: a logged-in user creates a credential for their agent, with kind `agent` and owner = the user.
The server then sees the agent and the person behind it, and the user can stop the agent without losing their own access.

- **Exists now:** an administrator can issue an agent credential with an owner.
- **Missing:** a safe way for users to do this themselves, a list of their agents, and an expiry time. Agent ids must also be
  unique, because revocation uses the kind and id, not the owner.
- **Limit:** it works only if the agent uses its own credential. An agent that can read the user's credential can still use it
  and be reported as `user`.
- **Not unique:** Auth0, WorkOS and Keycloak have similar ideas, and typed API keys may be enough.

Do not build it yet. First find out in the interviews whether teams need it.

## What would change our view
We plan to talk with 10 API teams before we add large features. Strong evidence would be a wrong label that cost a team time or
money, a reason why typed API keys were not enough, and a trial in observe mode. If you have such a case, please open an issue.

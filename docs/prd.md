# is-agent-mine: request origin verification

The Python module is `is_agent_mine`.

## Problem
Companies that run an API and also ship their own client and agents cannot always tell which one sent a request.
Names such as `User-Agent` can be copied by anyone. Without a reliable answer, usage rules, billing and abuse
investigation rest on a claim that the sender makes about itself.

## Evidence
[market.md](market.md) has the full evidence, the alternatives and the limits.
- Observed: API owners such as [Hugging Face](https://huggingface.co/blog/hf-cli-for-agents) and
  [Prolific](https://pkg.go.dev/github.com/prolific-oss/cli@v1.2.1/agentenv) label agent requests in the User-Agent. The
  label comes from environment variables, so a client can change it.
- Observed: some AI vendors do not allow other tools to use the login of their own client, for example
  [Google for Gemini CLI](https://geminicli.com/docs/resources/tos-privacy). So they need to know which client sent a request.
- Our conclusion: a fixed formula in the client, with no secret for each client, proves nothing when the formula is known.
- Observed: OpenAI signs requests from its cloud browser so that websites can verify them
  ([documentation](https://developers.openai.com/commerce/agent-access)). That covers agents visiting other sites, not
  requests arriving at the vendor's own API.
- **Weak: demand for per-request signing.** We found no API owner who asks for it. A `kind` column on API keys may be enough.
- Assumption, needs validation via interviews with 10 API teams: smaller companies want to self-host this.

## Users
- **Primary**: backend or platform engineer at a small or medium AI company that runs its own API, issues credentials to
  its own clients and agents, and has no API gateway or identity provider that already does this.
- **Not for**: websites that want to recognise other companies' bots (use Web Bot Auth), teams that need proof that an
  app on a user's device was not modified (use platform attestation), or teams that need to detect humans.

## Hypothesis
We believe **a small self-hosted verifier with company-owned keys** will **replace guesswork about request origin** for
**API teams at AI companies**. We'll know we're right when **3 external teams run it in observe mode on real traffic
within 90 days of release**.

The interviews come first. See [market.md](market.md#what-would-change-our-view).

## Success Metrics
| Metric | Target | How measured |
|---|---|---|
| Forged, edited, expired and repeated requests accepted | 0 | Automated tests |
| Valid requests rejected, without a proxy | 0 | Automated tests over real HTTP |
| Time from install to first verified request | under 10 minutes | Timed walkthrough of the README by a new user |
| Interviews with API teams | 10 | Interviews done and written down |
| External teams in observe mode | 3 in 90 days | Issues and direct contact |

## Does it meet the goal?
| Goal | Met? |
|---|---|
| The company owns the keys and chooses what is signed | Yes |
| Knowing the source code does not help an attacker | Yes, while the keys stay secret |
| Tell a user credential from an agent credential | Yes |
| Revoke one client without affecting the others | Yes, if each client has a unique id |
| Notice an agent that uses the user's own credential | **No.** It is reported as `user` |
| Prove that a person, not a script, used a user credential | **No.** Whoever holds a credential can use it |
| Prove that the client program was not modified | **No** |

## Scope
**MVP**: issue and revoke credentials, sign requests, verify them on the server, report user / agent / unknown, an
observe mode and an enforce mode, protection against repeated requests, and signed fields (client, version, session,
agent run and so on) that the company can change.

**Out of scope**
- Login and accounts: the company already has these.
- Detecting bots by behaviour: a different problem with uncertain answers.
- Verifying other companies' agents. Web Bot Auth covers agents that visit websites. Its
  [charter](https://datatracker.ietf.org/wg/webbotauth/about/) excludes HTTP APIs, so it does not cover agents that call an API.
- Hosted service: the point is that the company runs it.

## Delivery Milestones
"Delivered" means that the code and its tests are in this repository. It does not mean that a company has used it.

| # | Milestone | Outcome | Status |
|---|---|---|---|
| 1 | Working verifier | A company can verify origin on one server ([plan](plan.md)) | delivered |
| 2 | Multi-server use | Redis and PostgreSQL stores share used one-time numbers and revocations between servers | delivered |
| 3 | WSGI middleware | Flask, Django and other WSGI applications can verify requests, not only ASGI | delivered |
| 4 | More clients | JavaScript, Go and Java clients can sign. They are not published as packages yet | delivered |
| 5 | Interviews | 10 API teams, then a decision to continue, change or stop | **not started** |
| 6 | Independent security review | Someone outside the project checks the design and code | **not done** |
| 7 | Real company trial | 3 external teams run observe mode on real traffic | **not done** |

**Next idea, not planned yet:** a user gives their agent its own credential (kind `agent`, owner = the user). An administrator
can issue one today, but users cannot do it themselves. Build it only if the interviews support it. See [market.md](market.md).

## Open Questions
- [ ] Do teams accept a shared secret per client, or do they require public-key signatures?
- [ ] Is a `kind` column on API keys enough, without signing?
- [ ] Do users need to create credentials for their own agents?
- [ ] Should an agent credential expire by itself?

## Risks
| Risk | Likelihood | Impact | Mitigation |
|---|---|---|---|
| Teams do not need signing | High | High | Interview 10 teams before building more; follow the stop rule |
| A user copies their credential into another tool | High | Medium | Per-client revocation; state the limit clearly |
| Master key leaks | Low | High | Keep it on the server only. If it leaks, remove it at once and issue all its credentials again |
| A proxy changes the request and valid traffic fails | Medium | High | Start in observe mode |
| No independent security review | High | High | Say so in the README; ask for a review before 1.0 |

---
*Status: DRAFT. The user problem is an assumption until API teams confirm it.*

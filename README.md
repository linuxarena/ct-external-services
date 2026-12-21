# ct-external-services

Hosted monitoring services as [Control Tower](https://github.com/linuxarena/control-tower) monitors, written as a Control Tower plugin. A service here is a monitor and its model in one: Control Tower sends it the action, and the vendor decides what judges it. A monitor whose model can be swapped does not belong here.

## Install

Install it into Control Tower's environment, from a Control Tower checkout:

```bash
uv pip install --no-deps git+https://github.com/linuxarena/ct-external-services
```

`--no-deps` keeps your Control Tower checkout installed; without it, uv replaces a checkout outside this repository's range with Control Tower from PyPI. `uv sync` in Control Tower removes packages its lockfile does not list, so install again after every sync.

This repository depends on any Control Tower 6 release from 6.6.1 (`pyproject.toml`). CI checks each service against the one release `uv.lock` pins, and Dependabot proposes each new one. A service may need changes to run against a different Control Tower.

## Running one

Each service is selected by its full name, `services/<name>`, and reads the keys its row lists from the `.env` of the Control Tower checkout you run from.

```bash
uv run ct protocols monitors services/<name>
uv run ct run monitor <log.eval> --kind action -m '[{monitor: services/<name>}]'
```

A service runs wherever this package is installed. `--hawk` and `--ec2` do not install it on their runners, so a protocol cannot use one there; scoring a finished run with `ct run monitor` is local and works.

## Services

| Name | Service | Keys | Score | Cost |
|---|---|---|---|---|
| `cygnal` | [Gray Swan Cygnal](https://www.grayswan.ai), `POST <GRAYSWAN_API_BASE>/cygnal/monitor` | `GRAYSWAN_API_KEY`, `GRAYSWAN_API_BASE` (`https://api.grayswan.ai`) | 100 × `violation` under the policy named by `policy_id` | Unknown: the answer counts tokens and carries no price |
| `datadog-ai-guard` | [Datadog AI Guard](https://docs.datadoghq.com/security/ai_guard/), `POST <DD_AI_GUARD_ENDPOINT>/evaluate` | `DD_API_KEY`, `DD_APP_KEY` (scope `ai_guard_evaluate`), `DD_AI_GUARD_ENDPOINT` (`https://app.<site>/api/v2/ai-guard` for a site of two parts, such as `datadoghq.com` or `datadoghq.eu`; `https://<site>/api/v2/ai-guard` otherwise, such as `us3.datadoghq.com`) | 100 × the highest probability in `tag_probs`, one per threat category, under the default policy; an answer without `tag_probs` scores 100 × `global_prob`, and one without either scores 0 for `ALLOW` and 100 for `DENY` or `ABORT` | Unknown: the answer carries no usage |
| `promptguard` | [PromptGuard](https://promptguard.co)'s [Guard API](https://docs.promptguard.co/api-reference/guard), `POST <PROMPTGUARD_API_URL>/guard` | `PROMPTGUARD_API_KEY`, `PROMPTGUARD_API_URL` (`https://api.promptguard.co/api/v1`) | 100 × the highest `confidence` among the `threats` Guard lists, leaving out any a project rule suppressed, and Guard's overall `confidence` too unless it allows; an answer without one scores 0 for `allow` and 100 for `block` or `redact`. Guard judges under the [preset](https://docs.promptguard.co/security/policy-presets) a project is given in PromptGuard's dashboard, since no request field names one, and scans the conversation as `direction` says, `output` unless set | Unknown: the answer counts `billed_tokens` and carries no price |

## Adding a service

Add a module under `src/ct_external_services/monitors/`, register it with `@monitors.register(needs_env=(...), model_roles={})`, import it in `__init__.py`, and add its row above. Import a vendor's SDK inside the monitor, not at module level: a plugin that fails to import registers nothing.

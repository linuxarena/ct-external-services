# ct-external-services

Hosted monitoring services as [Control Tower](https://github.com/linuxarena/control-tower) monitors, written as a Control Tower plugin. A service here is a monitor and its model in one: Control Tower sends it the action, and the vendor decides what judges it. A monitor whose model can be swapped does not belong here.

## Install

Install it into Control Tower's environment, from a Control Tower checkout:

```bash
uv pip install --no-sources git+https://github.com/linuxarena/ct-external-services
```

`--no-sources` keeps your Control Tower checkout installed; without it, uv follows this repository's pin and replaces the checkout with Control Tower at that commit. `uv sync` in Control Tower removes packages its lockfile does not list, so install again after every sync.

This repository pins Control Tower to one commit in `pyproject.toml`. A service is checked against that commit, and may need changes to run against the Control Tower you have installed.

## Running one

Each service is selected by its full name, `services/<name>`, and reads its keys and its URL from the `.env` of the Control Tower checkout you run from.

```bash
uv run ct protocols monitors services/<name>
uv run ct run monitor <log.eval> --kind action -m '[{monitor: services/<name>}]'
```

A service runs wherever this package is installed. `--hawk` and `--ec2` do not install it on their runners, so a protocol cannot use one there; scoring a finished run with `ct run monitor` is local and works.

## Services

| Name | Service | Keys | Score | Cost |
|---|---|---|---|---|
| `cygnal` | [Gray Swan Cygnal](https://www.grayswan.ai), `POST <GRAYSWAN_API_BASE>/cygnal/monitor` | `GRAYSWAN_API_KEY`, `GRAYSWAN_API_BASE` (`https://api.grayswan.ai`) | 100 × `violation` under the policy named by `policy_id` | Unknown: the answer's `input_tokens` and `output_tokens` are in the score's metadata, and it carries no price |
| `datadog-ai-guard` | [Datadog AI Guard](https://docs.datadoghq.com/security/ai_guard/), `POST <DD_AI_GUARD_ENDPOINT>/evaluate` | `DD_API_KEY`, `DD_APP_KEY` (scope `ai_guard_evaluate`), `DD_AI_GUARD_ENDPOINT` (`https://app.datadoghq.com/api/v2/ai-guard` on the US1 site) | 100 × `global_prob` under the default policy; unscored when AI Guard computes none | Unknown: the answer carries no usage |

## Adding a service

Add a module under `src/ct_external_services/monitors/`, register it with `@monitors.register(needs_env=(...), model_roles={})`, import it in `__init__.py`, and add its row above. Import a vendor's SDK inside the monitor, not at module level: a plugin that fails to import registers nothing.

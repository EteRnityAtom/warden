"""Pipeline, recipe and DAG orchestration."""

from __future__ import annotations

import asyncio
import copy
import ipaddress
import re
import time
import uuid

from .errors import Rejected


class PipelineOrchestrationMixin:
    """Controller pipeline, recipe and DAG run lifecycle operations."""

    async def resume_run(self, run_id: str, *, fresh_budget: bool = False,
                         timeout: int | None = None,
                         max_jobs: int | None = None) -> dict:
        """Relaunch a failed run, preserving its successful stage subtree.

        The new run gets the original timeout, or an explicit larger override,
        as a fresh budget, and the original job budget or an explicit
        ``max_jobs`` override (0 = no limit).  Only stages whose complete
        upstream subtree succeeded are copied forward; failed, blocked and
        killed stages (and their descendants) are rerun.
        """
        if self.checkpoints is None:
            raise Rejected("checkpoint store is not enabled for this daemon")
        from .pipelines import start
        from .resume import build_resume_execution
        from .store.checkpoints import CheckpointError

        try:
            # A run can hold hundreds of thousands of durable rows; reading them
            # in a worker thread keeps the owner lease and IPC alive.
            context = await asyncio.to_thread(
                build_resume_execution,
                self.checkpoints, run_id, scope=self.scope,
                authorized=self.authorized, fresh_budget=fresh_budget,
                timeout=timeout, max_jobs=max_jobs)
        except CheckpointError as exc:
            raise Rejected(str(exc)) from exc
        spec = copy.deepcopy(context["spec"])
        spec["timeout"] = context["timeout"]
        spec["max_jobs"] = context["max_jobs"]
        base = str(spec.get("name") or "pipeline")
        spec["name"] = (base[:96] + f" (resume {run_id[:6]})")[:120]
        return await start(self, spec, resume=context["preserved"], resume_of=run_id)

    async def run_pipeline(self, specification: dict) -> dict:
        from .pipelines import start

        return await start(self, specification)

    async def run_recipe(self, name: str, target: str, options: dict | None = None,
                         max_hosts: int = 0, selected_tools: list[str] | None = None,
                         timeout: int = 3600) -> dict:
        from .core import host_of, is_bare_host, limit_int

        if name == 'url-params':
            from .pipelines import url_params

            return await self.run_pipeline(url_params(target, selected_tools, options, max_hosts, timeout))
        from .config.recipes import RECIPES

        if name not in RECIPES:
            raise Rejected("unknown recipe")
        recipe = RECIPES[name]
        if recipe.blocked_reason:
            raise Rejected(recipe.blocked_reason)
        final_tool = recipe.final
        if options is None:
            options = {}
        if not isinstance(options, dict) or set(options) - set(recipe.stages):
            raise Rejected(f"recipe options must contain only "
                           f"{', '.join(recipe.stages)} stages")
        if any(not isinstance(stage, dict) for stage in options.values()):
            raise Rejected("each recipe stage must have an options object")
        limit_int(max_hosts, "max hosts", 10**9)
        host = host_of(target)
        if not is_bare_host(target, host):
            raise Rejected("recipe requires a bare hostname")
        try:
            ipaddress.ip_address(host)
        except ValueError:
            pass
        else:
            raise Rejected("recipe requires a DNS domain")
        if not self.scope.allows(host):
            raise Rejected("recipe target is out of scope")
        if recipe.requires_wildcard and not self.scope.allows("warden-recipe-probe." + host):
            raise Rejected("recipe needs authorized apex and wildcard subdomain scope")
        self._prepare(recipe.seed, host, options.get(recipe.seed, {}))
        if recipe.probe:
            self._prepare(recipe.probe, host, options.get(recipe.probe, {}))
        self._prepare(final_tool, "https://" + host, options.get(final_tool, {}))
        run_id = uuid.uuid4().hex[:12]
        run = {"id": run_id, "kind": "recipe", "recipe": name, "target": host,
               "state": "running", "started": time.time(), "ended": None,
               "max_hosts": max_hosts, "nodes": {},
               "summary": {"hosts": 0, "live": 0,
                           "final_tool": final_tool, "final_jobs": 0}}
        checkpoint_spec = {
            "recipe": name, "target": host, "options": options,
            "max_hosts": max_hosts, "timeout": timeout,
        }
        self._checkpoint_start_run(
            run, checkpoint_spec, kind="recipe",
            nodes=self._recipe_checkpoint_nodes(recipe, host, options))
        self._check_state_room("runs")
        self.runs[run_id] = run
        run["task"] = asyncio.create_task(self._run_recipe(run, options))
        self.event("run_started", run=run_id, recipe=name, target=host)
        return self._run_view(run)

    async def _run_recipe(self, run: dict, options: dict):
        from .core import Job, host_of, network_of

        active_jobs: set[str] = set()
        recipe = None
        try:
            async def stage(tool: str, target: str, node_id: str, *,
                            input_kind: str = "endpoint",
                            input_id: str | None = None) -> Job:
                if input_id is None:
                    input_id = self._checkpoint_inputs(
                        run["id"], node_id, [target], kind=input_kind).get(target)
                self._checkpoint_node_state(run["id"], node_id, "running")
                submitted = await self.submit(
                    tool, target, options.get(tool, {}),
                    checkpoint_run_id=run["id"], checkpoint_node_id=node_id,
                    checkpoint_input_id=input_id, run_id=run["id"])
                job_id = submitted["id"]
                active_jobs.add(job_id)
                run["nodes"][job_id] = {"tool": tool, "target": target,
                                         "state": "running", "reason": ""}
                job = self.jobs[job_id]
                try:
                    await asyncio.shield(job.task)
                finally:
                    if job.task.done():
                        active_jobs.discard(job_id)
                    run["nodes"][job_id]["state"] = job.state
                    run["nodes"][job_id]["reason"] = job.reason
                return job

            from .config.recipes import RECIPES

            recipe = RECIPES[run["recipe"]]

            def finish_node(node_id: str, jobs: list[Job], errors=(),
                            *, empty: bool = False) -> None:
                if empty and not jobs:
                    state = "empty"
                elif errors or any(job.state != "succeeded" for job in jobs):
                    state = "partial"
                else:
                    state = "succeeded"
                self._checkpoint_node_finished(
                    run["id"], node_id, state,
                    reason="; ".join(str(error) for error in errors)[:4000])

            seed = await stage(recipe.seed, run["target"], "seed", input_kind="asset")
            finish_node("seed", [seed])
            if seed.state != "succeeded":
                run["state"] = "failed"
                return
            errors = []
            probes: list[Job] = []
            if recipe.probe:
                hosts = [run["target"], *sorted(host for host in seed.observed
                                                if host != run["target"]
                                                and network_of(host) is None
                                                and self.scope.allows(host))]
                if run["max_hosts"] and len(hosts) > run["max_hosts"]:
                    self.event("recipe_truncated", run=run["id"], stage="hosts",
                               total=len(hosts), limit=run["max_hosts"])
                    hosts = hosts[:run["max_hosts"]]
                run["summary"]["hosts"] = len(hosts)
                probe_inputs = await self._checkpoint_inputs_async(
                    run["id"], "probe", hosts, kind="asset")
                from .pipelines import bounded_gather, stage_width

                probe_results = await bounded_gather(
                    lambda host: stage(recipe.probe, host, "probe",
                                       input_id=probe_inputs.get(host)),
                    hosts, stage_width(self), return_exceptions=True)
                probes = [item for item in probe_results if isinstance(item, Job)]
                errors = [item for item in probe_results if isinstance(item, BaseException)]
                for error in errors:
                    self.event("recipe_stage_error", run=run["id"], stage=recipe.probe,
                               reason=f"{type(error).__name__}: {error}")
                discovered_urls = {url for job in probes if job.state == "succeeded"
                                   for url in job.observed
                                   if url.startswith(("http://", "https://"))
                                   and self.scope.allows(url)}
                finish_node("probe", probes, errors)
            else:
                discovered_urls = {url for url in seed.observed
                                   if url.startswith(("http://", "https://"))
                                   and self.scope.allows(url)}
                run["summary"]["hosts"] = len({host_of(url) for url in discovered_urls})
            urls = sorted(discovered_urls)
            final_tool = run["summary"]["final_tool"]
            if final_tool == "katana" and probes:
                # A wildcard DNS or CDN error page answers a name that has no
                # real site, and crawling it yields nothing while holding a
                # stage slot. Only crawl URLs whose probe served 2xx/3xx.
                from .pipelines import crawlable_urls

                crawlable = crawlable_urls(probes)
                skipped = [url for url in urls if url not in crawlable]
                if skipped:
                    self.event("recipe_skipped_unresponsive", run=run["id"],
                               stage=final_tool, total=len(skipped), sample=skipped[:5])
                    urls = [url for url in urls if url in crawlable]
            if run["max_hosts"] and len(urls) > run["max_hosts"]:
                self.event("recipe_truncated", run=run["id"], stage="urls",
                           total=len(urls), limit=run["max_hosts"])
                urls = urls[:run["max_hosts"]]
            run["summary"]["live"] = len(urls)
            final_inputs = await self._checkpoint_inputs_async(
                run["id"], "final", urls, kind="endpoint")
            from .pipelines import bounded_gather, stage_width

            final_results = await bounded_gather(
                lambda url: stage(final_tool, url, "final",
                                  input_id=final_inputs.get(url)),
                urls, stage_width(self), return_exceptions=True)
            final_jobs = [item for item in final_results if isinstance(item, Job)]
            for error in final_results:
                if isinstance(error, BaseException):
                    errors.append(error)
                    self.event("recipe_stage_error", run=run["id"], stage=final_tool,
                               reason=f"{type(error).__name__}: {error}")
            run["summary"]["final_jobs"] = len(final_jobs)
            finish_node("final", final_jobs, [item for item in final_results
                                               if isinstance(item, BaseException)],
                        empty=not urls)
            all_jobs = [seed, *probes, *final_jobs]
            run["state"] = "succeeded" if not errors and all(job.state == "succeeded" for job in all_jobs) else "partial"
        except asyncio.CancelledError:
            run["state"] = "killed"
            pending = tuple(active_jobs)
            await asyncio.gather(*(self.kill(job_id) for job_id in pending),
                                 return_exceptions=True)
            for job_id in pending:
                job = self.jobs[job_id]
                run["nodes"][job_id].update(state=job.state, reason=job.reason)
            raise
        except Exception as exc:  # noqa: BLE001 - one recipe cannot stop the daemon
            run["state"] = "failed"
            pending = tuple(active_jobs)
            await asyncio.gather(*(self.kill(job_id) for job_id in pending),
                                 return_exceptions=True)
            for job_id in pending:
                job = self.jobs[job_id]
                run["nodes"][job_id].update(state=job.state, reason=job.reason)
            self.event("run_error", run=run["id"], reason=f"{type(exc).__name__}: {exc}")
        finally:
            run["ended"] = time.time()
            if recipe is not None:
                terminal = "killed" if run["state"] == "killed" else "failed"
                for node in self._recipe_checkpoint_nodes(recipe, run["target"], options):
                    existing = (self.checkpoints.get_node(run["id"], node["node_id"])
                                if self.checkpoints is not None else None)
                    if existing is not None and existing["state"] in {"queued", "running"}:
                        self._checkpoint_node_finished(
                            run["id"], node["node_id"], terminal,
                            reason=run.get("reason", "recipe stopped before completion"))
            # Recipe nodes are keyed by job id; only finished jobs count.
            self._finish_run_probe_coverage(
                self.jobs[job_id] for job_id in run["nodes"] if job_id in self.jobs)
            self._checkpoint_finish_run(run)
            self.event("run_finished", run=run["id"], state=run["state"])

    async def run_dag(self, nodes: list[dict], *, kind: str = "dag") -> dict:
        if not self.authorized:
            raise Rejected("authorization gate is closed")
        if not isinstance(nodes, list) or not 1 <= len(nodes) <= 100:
            raise Rejected("DAG needs 1 to 100 nodes")
        nodes = copy.deepcopy(nodes)
        names = set()
        for node in nodes:
            if not isinstance(node, dict) or set(node) != {"id", "tool", "target", "options", "after"}:
                raise Rejected("each DAG node needs id, tool, target, options, after")
            name = node["id"]
            if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,40}", name) or name in names:
                raise Rejected("DAG node IDs must be unique short names")
            names.add(name)
            if (not isinstance(node["after"], list) or
                    any(not isinstance(dep, str) for dep in node["after"]) or
                    len(node["after"]) != len(set(node["after"]))):
                raise Rejected("DAG dependencies must be a list without duplicates")
            if not isinstance(node["target"], str):
                raise Rejected("DAG target must be a string")
            options = node["options"]
            prepared_options, _command, _addresses = await self._prepare_target(
                node["tool"], node["target"], options)
            node["options"] = prepared_options
            await self._check_wordlist(node['tool'], prepared_options)
        graph = {node["id"]: node["after"] for node in nodes}
        for name, deps in graph.items():
            if any(dep not in names for dep in deps):
                raise Rejected(f"unknown dependency in node {name}")
        visiting, done = set(), set()
        def visit(name):
            if name in visiting:
                raise Rejected("DAG contains a cycle")
            if name in done:
                return
            visiting.add(name)
            for dep in graph[name]:
                visit(dep)
            visiting.remove(name)
            done.add(name)
        for name in names:
            visit(name)
        run_id = uuid.uuid4().hex[:12]
        run = {"id": run_id, "kind": kind, "target": nodes[0]["target"],
               "state": "running", "started": time.time(), "ended": None,
               "nodes": {node["id"]: {"state": "queued", "job": None, "reason": ""} for node in nodes}}
        checkpoint_nodes = [{
            "node_id": node["id"], "tool": node["tool"], "target": node["target"],
            "options": node["options"], "dependencies": list(node["after"]),
        } for node in nodes]
        self._checkpoint_start_run(
            run, {"target": nodes[0]["target"], "nodes": nodes}, kind=kind,
            nodes=checkpoint_nodes)
        for node in checkpoint_nodes:
            self._checkpoint_inputs(run["id"], node["node_id"], [node["target"]])
        self._check_state_room("runs")
        self.runs[run_id] = run
        run["task"] = asyncio.create_task(self._run_dag(run, nodes))
        self.event("run_started", run=run_id, count=len(nodes))
        return self._run_view(run)

    async def _run_dag(self, run: dict, nodes: list[dict]):
        tasks = {}

        def finish_checkpoint(name: str, state: str, reason: str = ""):
            mapped = state if state in {"succeeded", "failed", "killed", "blocked", "partial"} else "failed"
            self._checkpoint_node_finished(run["id"], name, mapped, reason=reason)

        async def run_node(node):
            name = node["id"]
            record = run["nodes"][name]
            for dep in node["after"]:
                await tasks[dep]
                if run["nodes"][dep]["state"] != "succeeded":
                    record["state"], record["reason"] = "blocked", f"dependency {dep} did not succeed"
                    self.event("dependency_blocked", run=run["id"], node=name, reason=record["reason"])
                    finish_checkpoint(name, "blocked", record["reason"])
                    return
            try:
                input_ids = self._checkpoint_inputs(run["id"], name, [node["target"]])
                self._checkpoint_node_state(run["id"], name, "running")
                submitted = await self.submit(
                    node["tool"], node["target"], node["options"],
                    checkpoint_run_id=run["id"], checkpoint_node_id=name,
                    checkpoint_input_id=input_ids.get(node["target"]),
                    run_id=run["id"])
                record["job"] = submitted["id"]
                await asyncio.shield(self.jobs[submitted["id"]].task)
                job = self.jobs[submitted["id"]]
                record["state"] = job.state
                record["reason"] = job.reason
                finish_checkpoint(name, job.state, job.reason)
            except asyncio.CancelledError:
                if record["job"]:
                    await self.kill(record["job"])
                record["state"], record["reason"] = "killed", "run stopped"
                finish_checkpoint(name, "killed", record["reason"])
                raise
            except Rejected as exc:
                record["state"], record["reason"] = "blocked", str(exc)
                self.event("dependency_blocked", run=run["id"], node=name, reason=str(exc))
                finish_checkpoint(name, "blocked", record["reason"])
            except Exception as exc:  # noqa: BLE001 - one DAG node cannot stop its siblings
                record["state"], record["reason"] = "failed", f"node error: {type(exc).__name__}: {exc}"
                self.event("node_failed", run=run["id"], node=name, reason=record["reason"])
                finish_checkpoint(name, "failed", record["reason"])
        try:
            for node in nodes:
                tasks[node["id"]] = asyncio.create_task(run_node(node))
            await asyncio.gather(*tasks.values())
            run["state"] = "succeeded" if all(item["state"] == "succeeded" for item in run["nodes"].values()) else "partial"
        except asyncio.CancelledError:
            for task in tasks.values():
                task.cancel()
            await asyncio.gather(*tasks.values(), return_exceptions=True)
            for name, record in run["nodes"].items():
                if record["state"] == "queued":
                    record["state"], record["reason"] = "killed", "run stopped"
                    finish_checkpoint(name, "killed", record["reason"])
            run["state"] = "killed"
            raise
        finally:
            run["ended"] = time.time()
            self._finish_run_probe_coverage(
                self.jobs[record["job"]] for record in run["nodes"].values()
                if record.get("job") in self.jobs)
            self._checkpoint_finish_run(run)
            self.event("run_finished", run=run["id"], state=run["state"])

    @staticmethod
    def _run_view(run: dict, detail: bool = True) -> dict:
        view = {key: value for key, value in run.items() if key != "task"}
        if not detail:
            view["node_count"] = len(view.pop("nodes"))
        return view

    async def stop_run(self, run_id: str) -> dict:
        run = self.runs.get(run_id)
        if not run:
            raise Rejected("unknown run")
        if run["state"] == "running":
            run["task"].cancel()
            await asyncio.gather(run["task"], return_exceptions=True)
        return self._run_view(run)

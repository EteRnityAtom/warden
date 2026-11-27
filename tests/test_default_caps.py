"""Default capacity limits: bounded by default, explicit 0 stays the opt-out."""

import asyncio

from warden.capacity import (DEFAULT_MAX_CANDIDATES, DEFAULT_MAX_OUTPUT_LINES,
                             workspace_limits)
from warden.core import Controller, Scope
from warden.pipelines import DEFAULT_MAX_JOBS, validate


def _close(controller):
    asyncio.run(controller.close())


def test_controller_defaults_bound_candidates_and_job_output():
    controller = Controller(Scope(["example.com"]), True)
    try:
        assert DEFAULT_MAX_CANDIDATES == 50_000
        assert controller.max_candidates == DEFAULT_MAX_CANDIDATES
        assert controller.max_output_lines == DEFAULT_MAX_CANDIDATES
        assert controller.max_job_outputs == DEFAULT_MAX_CANDIDATES
    finally:
        _close(controller)


def test_explicit_zero_keeps_the_documented_unlimited_opt_out():
    unlimited = Controller(Scope(["example.com"]), True, max_candidates=0)
    try:
        assert unlimited.max_candidates is None
        assert unlimited.max_job_outputs is None
        # With no candidate cap, a job's output still has a workspace default.
        assert unlimited.max_output_lines == DEFAULT_MAX_OUTPUT_LINES
    finally:
        _close(unlimited)
    raw = Controller(Scope(["example.com"]), True, max_output_lines=0)
    try:
        assert raw.max_output_lines is None
    finally:
        _close(raw)


def test_workspace_limits_carry_the_candidate_default_and_allow_zero():
    assert workspace_limits()["max_candidates"] == DEFAULT_MAX_CANDIDATES
    assert workspace_limits({"max_candidates": 0})["max_candidates"] == 0


def test_pipeline_defaults_carry_a_job_budget_and_allow_explicit_zero():
    controller = Controller(Scope(["lab.test"]), True, native_mode=True)
    try:
        spec = validate(controller, {"version": 1, "target": "lab.test",
                                     "nodes": [{"id": "probe", "tool": "httpx"}]},
                        check_tools=False)
        assert DEFAULT_MAX_JOBS == 1000
        assert spec["max_jobs"] == DEFAULT_MAX_JOBS
        explicit = validate(controller, {"version": 1, "target": "lab.test",
                                         "max_jobs": 0,
                                         "nodes": [{"id": "probe", "tool": "httpx"}]},
                            check_tools=False)
        assert explicit["max_jobs"] == 0
    finally:
        _close(controller)

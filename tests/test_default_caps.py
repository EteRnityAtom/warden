"""Default capacity limits: discovery and job output are unlimited by default."""

import asyncio

from warden.capacity import (DEFAULT_MAX_CANDIDATES, DEFAULT_MAX_OUTPUT_LINES,
                             MAX_PARALLEL, MAX_RATE_CAP, UNLIMITED_WORKSPACE_LIMITS,
                             workspace_limits)
from warden.core import Controller, Scope
from warden.pipelines import validate


def _close(controller):
    asyncio.run(controller.close())


def test_controller_defaults_have_no_candidate_or_job_output_cap():
    controller = Controller(Scope(["example.com"]), True)
    try:
        assert DEFAULT_MAX_CANDIDATES == 0
        assert controller.max_candidates is None
        assert controller.max_output_lines is None
        assert controller.max_job_outputs is None
    finally:
        _close(controller)


def test_explicit_zero_keeps_the_documented_unlimited_opt_out():
    unlimited = Controller(Scope(["example.com"]), True, max_candidates=0)
    try:
        assert unlimited.max_candidates is None
        assert unlimited.max_job_outputs is None
        assert unlimited.max_output_lines is None
    finally:
        _close(unlimited)
    raw = Controller(Scope(["example.com"]), True, max_output_lines=0)
    try:
        assert raw.max_output_lines is None
    finally:
        _close(raw)


def test_workspace_limits_default_to_unlimited_and_allow_zero():
    assert workspace_limits() == UNLIMITED_WORKSPACE_LIMITS
    assert workspace_limits()["max_candidates"] == DEFAULT_MAX_CANDIDATES == 0
    assert workspace_limits()["max_output_lines"] == DEFAULT_MAX_OUTPUT_LINES == 0
    assert workspace_limits({"max_candidates": 0})["max_candidates"] == 0
    limits = workspace_limits({"max_candidates": 0, "max_output_lines": 0})
    assert limits["max_candidates"] == limits["max_output_lines"] == 0


def test_unlimited_workspace_settings_cover_daemon_flags_and_limits():
    from warden.cli import parser

    assert workspace_limits(UNLIMITED_WORKSPACE_LIMITS) == UNLIMITED_WORKSPACE_LIMITS
    args = parser().parse_args([
        "daemon", "--authorized", "--parallel", str(MAX_PARALLEL),
        "--host-parallel", str(MAX_PARALLEL), "--rate-cap", str(MAX_RATE_CAP),
        "--host-rate-cap", str(MAX_RATE_CAP), "--max-candidates", "0",
        "--max-output-lines", "0"])
    assert (args.parallel, args.host_parallel, args.rate_cap, args.host_rate_cap,
            args.max_candidates, args.max_output_lines) == (
                MAX_PARALLEL, MAX_PARALLEL, MAX_RATE_CAP, MAX_RATE_CAP, 0, 0)
    controller = Controller(Scope(["example.com"]), True, parallel=args.parallel,
                            rate_cap=args.rate_cap, host_parallel=args.host_parallel,
                            host_rate_cap=args.host_rate_cap,
                            max_candidates=args.max_candidates,
                            max_output_lines=args.max_output_lines)
    try:
        assert controller.parallel == controller.host_parallel == MAX_PARALLEL
        assert controller.rate_cap == controller.host_rate_cap == MAX_RATE_CAP
        assert controller.max_candidates is None
        assert controller.max_output_lines is None
    finally:
        _close(controller)


def test_pipeline_validation_has_no_job_budget():
    controller = Controller(Scope(["lab.test"]), True, native_mode=True)
    try:
        spec = validate(controller, {"version": 1, "target": "lab.test",
                                     "nodes": [{"id": "probe", "tool": "httpx"}]},
                        check_tools=False)
        assert "max_jobs" not in spec
        legacy = validate(controller, {"version": 1, "target": "lab.test",
                                       "max_jobs": 25,
                                       "nodes": [{"id": "probe", "tool": "httpx"}]},
                          check_tools=False)
        assert "max_jobs" not in legacy
    finally:
        _close(controller)

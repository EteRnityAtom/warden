"""Cloud band.

Only target-keyed cloud tooling becomes an adapter. The provider CLIs
(``aws``/``az``/``gcloud``), ``prowler``, ``scout``, ``pacu`` and ``cloudlist``
authenticate an account; they do not take a scan target, so they belong to
``doctor`` identity checks and to the operator's own credential context instead
of the job runner. ``cloud_enum`` remains blocked at launch because its derived
provider probes cannot currently be gated before transmission.
"""

from __future__ import annotations

from .spec import ToolSpec, bare_host, plain_line

SPECS = (
    ToolSpec("cloud_enum", "cloud_enum",
             lambda t, o, r: ["cloud_enum", "-k", bare_host(t, "cloud_enum"),
                              "-l", "/dev/stdout"],
             plain_line,
             options=frozenset(),
             notes="public bucket and app discovery for one keyword; stdout only",
             blocked_reason="cloud_enum probes provider assets it derives from a keyword; "
                            "Warden cannot gate those outbound probes by its scope"),
)

__all__ = ["SPECS"]

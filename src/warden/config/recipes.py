"""Recipe catalogue.

A recipe is a seed stage, an optional probe stage and a final stage, run in
that order with scope checks at every hop. Recipes are data, so adding a
workflow never touches the runner.

The cloud recipe is catalogued but blocked until its provider-derived outbound
probes can be gated. Filtering results after a probe is insufficient.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Recipe:
    name: str
    seed: str
    probe: str | None
    final: str
    requires_wildcard: bool
    description: str
    blocked_reason: str = ""

    @property
    def stages(self) -> tuple[str, ...]:
        return tuple(stage for stage in (self.seed, self.probe, self.final) if stage)


RECIPES = {
    "subdomain-web": Recipe(
        "subdomain-web", "subfinder", "httpx", "katana", True,
        "subdomain enumeration, live host probe, then crawl the surviving URLs"),
    "subdomain-nuclei": Recipe(
        "subdomain-nuclei", "subfinder", "httpx", "nuclei", True,
        "subdomain enumeration, live host probe, then reviewed local templates"),
    "cloud-enum": Recipe(
        "cloud-enum", "cloud_enum", None, "httpx", False,
        "public cloud asset discovery, then HTTP probe of the discovered URLs",
        "cloud_enum provider-derived outbound probes lack a scope-enforcing route"),
}


def stages(recipe: Recipe) -> tuple[str, ...]:
    return recipe.stages


def catalogue() -> list[dict]:
    return [{"name": recipe.name, "seed": recipe.seed, "probe": recipe.probe,
             "final": recipe.final, "requires_wildcard": recipe.requires_wildcard,
             "stages": list(recipe.stages), "description": recipe.description}
            | {"available": not bool(recipe.blocked_reason), "blocked_reason": recipe.blocked_reason,
               "requires_selection": False}
            for recipe in RECIPES.values()] + [{"name": "url-params", "available": True,
                "requires_selection": True, "blocked_reason": "", "requires_wildcard": False,
                "seed": None, "probe": None, "final": None, "stages": [],
                "description": "Explicitly selected discovery/crawl/parameter tools; parameter-URL results"}]


__all__ = ["RECIPES", "Recipe", "catalogue", "stages"]

import json

from warden.workflow_archetypes import list_archetypes

spec = list_archetypes()[0]
pipeline = dict(spec["pipeline"])
pipeline["target"] = "coderabbit.ai"
with open("/tmp/cr-deep8.json", "w") as handle:
    json.dump(pipeline, handle, indent=1)
print("wrote", len(pipeline["nodes"]), "nodes;",
      "probe codes:", pipeline["nodes"][[node["id"] for node in pipeline["nodes"]].index("probe")]["options"]["match_codes"])

import json
import subprocess

out = subprocess.run(["/tmp/wgate/bin/python", "-m", "warden",
                      "--socket", "/home/user/.warden-cr/run/warden.sock",
                      "run-progress", "a1084cf67624"], capture_output=True, text=True).stdout
data = json.loads(out)
if "result" not in data:
    raise SystemExit(data)
data = data["result"]
print("run", data["id"], data["state"])
for stage in data["stages"]:
    print(f"{stage['id']:<13}{stage['tool']:<13}{stage['state']:<11}"
          f"in={stage.get('input_count')} out={stage.get('output_count')} "
          f"el={stage.get('elapsed_seconds')} jobs={stage.get('job_states')}")

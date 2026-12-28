// Runs detector.py in Pyodide, off the main thread. py/detector.py is a byte-for-byte copy of
// backend/detector.py (scripts/sync_demo.py keeps it so). The address arrives by postMessage
// and is never put in a network request; only the runtime and the detector file are downloaded.
const PYODIDE = "https://cdn.jsdelivr.net/pyodide/v314.0.8/full/";

// Mirrors what the API does around evaluate_url: trim, length limit, unparseable input.
const WRAPPER = `
import json
from detector import MAX_URL_LENGTH, evaluate_url

def score(text):
    url = text.strip()
    if not url:
        return json.dumps({"invalid": "URL cannot be empty"})
    if len(url) > MAX_URL_LENGTH:
        return json.dumps({"invalid": f"URL is longer than {MAX_URL_LENGTH} characters"})
    try:
        url.encode("utf-8")
        return json.dumps({"result": evaluate_url(url)})
    except ValueError as problem:
        return json.dumps({"invalid": str(problem) or "URL could not be parsed"})
`;

let booting = null;

async function boot() {
  postMessage({ type: "stage", stage: "runtime" });
  const { loadPyodide } = await import(`${PYODIDE}pyodide.mjs`);
  const python = await loadPyodide({ indexURL: PYODIDE });

  postMessage({ type: "stage", stage: "detector" });
  const response = await fetch(new URL("py/detector.py", self.location.href));
  if (!response.ok) throw new Error(`detector.py answered ${response.status}`);
  python.FS.writeFile("detector.py", await response.text());
  python.runPython(`import sys\nsys.path.insert(0, ".")\n${WRAPPER}`);

  postMessage({ type: "ready" });
  return python.globals.get("score");
}

onmessage = async ({ data }) => {
  try {
    booting = booting || boot();
    const score = await booting;
    if (data.type !== "score") return;
    postMessage({ type: "scored", id: data.id, ...JSON.parse(score(data.url)) });
  } catch (error) {
    postMessage({ type: "failed", id: data.id, message: String(error && error.message || error) });
  }
};

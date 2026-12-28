// Page-side handle on the Pyodide worker. Nothing is downloaded until warm() or score() is
// first called.
(() => {
  const TIMEOUT_MS = 90000;
  let worker = null;
  let ready = false;
  let nextId = 0;
  const waiting = new Map();
  const listeners = new Set();

  const tell = (stage) => listeners.forEach((listen) => listen(stage));

  function stop(message) {
    if (worker) worker.terminate();
    worker = null;
    ready = false;
    const error = new Error(message);
    waiting.forEach(({ reject, timer }) => {
      clearTimeout(timer);
      reject(error);
    });
    waiting.clear();
    tell("failed");
  }

  function start() {
    if (worker) return;
    worker = new Worker("worker.js", { type: "module" });
    worker.onerror = (event) => {
      event.preventDefault();
      stop("The Python runtime could not be started in this browser.");
    };
    worker.onmessage = ({ data }) => {
      if (data.type === "stage") return tell(data.stage);
      if (data.type === "ready") {
        ready = true;
        return tell("ready");
      }
      const call = waiting.get(data.id);
      // A failure means the worker is unusable, whoever asked: discard it so a retry starts clean.
      if (data.type === "failed") return stop(data.message);
      if (!call) return undefined;
      waiting.delete(data.id);
      clearTimeout(call.timer);
      return data.invalid ? call.resolve({ invalid: data.invalid }) : call.resolve({ result: data.result });
    };
  }

  window.VanguardEngine = {
    get ready() {
      return ready;
    },
    onStage(listen) {
      listeners.add(listen);
    },
    warm() {
      if (worker || !navigator.onLine) return;
      start();
      worker.postMessage({ type: "warm" });
    },
    score(url) {
      return new Promise((resolve, reject) => {
        start();
        const id = ++nextId;
        const timer = setTimeout(() => stop("The download took too long."), TIMEOUT_MS);
        waiting.set(id, { resolve, reject, timer });
        worker.postMessage({ type: "score", id, url });
      });
    }
  };
})();

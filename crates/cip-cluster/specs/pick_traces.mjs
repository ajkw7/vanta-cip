// Copies a few of the traces in one directory to another, which together show as much as all of
// them do, and leaves out the variables that src/quint_replay.rs does not compare.
// usage: node pick_traces.mjs <from> <to>
import fs from "node:fs";
import path from "node:path";

const [from, to] = process.argv.slice(2);
const source = fs.readFileSync(path.join(import.meta.dirname, "../src/quint_replay.rs"), "utf8");
const list = source.match(/const COMPARED: .*?= \[(.*?)\];/s)[1];
const compared = [...list.matchAll(/"(\w+)"/g)].map((m) => m[1]);

const text = JSON.stringify;
const seen = (trace) => {
  const facts = new Set();
  trace.states.forEach((state, i) => {
    const { tag, value } = state.lastAction;
    facts.add(tag);
    for (const name of ["granted", "success"]) {
      if (value?.[name] !== undefined) facts.add(`${tag} ${name} ${value[name]}`);
    }
    for (const [, level] of state.featureLevel["#map"]) facts.add(`level ${text(level)}`);
    const before = trace.states[i - 1];
    if (!before) return;
    if (tag === "HandleInstallSnapshot" && text(before.snapshotIndex) !== text(state.snapshotIndex)) {
      facts.add("snapshot installed");
    }
    if (tag === "HandleAppendResp" && text(before.pendingReads).length > text(state.pendingReads).length) {
      facts.add("read completed");
    }
    state.dedupTable["#map"].forEach(([, table], n) => {
      const clients = new Set(table["#map"].map(([client]) => client));
      const old = before.dedupTable["#map"][n][1]["#map"];
      if (tag !== "CrashAndRestart" && old.some(([client]) => !clients.has(client))) {
        facts.add("client forgotten");
      }
    });
  });
  return facts;
};

const files = fs.readdirSync(from).filter((name) => name.endsWith(".itf.json")).sort();
const facts = files.map((name) => seen(JSON.parse(fs.readFileSync(path.join(from, name), "utf8"))));
const missing = new Set(facts.flatMap((f) => [...f]));
console.log(`${files.length} traces show: ${[...missing].sort().join(", ")}`);
fs.mkdirSync(to, { recursive: true });
for (const name of fs.readdirSync(to)) {
  if (name.endsWith(".itf.json")) fs.rmSync(path.join(to, name));
}
for (let n = 1; missing.size > 0; n++) {
  const gain = facts.map((f) => [...f].filter((fact) => missing.has(fact)).length);
  const best = gain.indexOf(Math.max(...gain));
  facts[best].forEach((fact) => missing.delete(fact));
  const trace = JSON.parse(fs.readFileSync(path.join(from, files[best]), "utf8"));
  const states = trace.states.map((state) =>
    Object.fromEntries(compared.map((name) => [name, state[name]])),
  );
  const out = path.join(to, `${n}.itf.json`);
  const meta = { format: "ITF", source: "cip_cluster.qnt", description: "Made by Quint, see specs/README.md" };
  const lines = states.map((state) => text(state)).join(",\n");
  fs.writeFileSync(out, `{"#meta":${text(meta)},"vars":${text(compared)},"states":[\n${lines}\n]}\n`);
  console.log(`${files[best]} -> ${out}`);
}

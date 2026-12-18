// sync_to_remote.js
// Incrementally push the local `intelliradar` database to a remote MongoDB.
//
// Run (driven by daily_sync.sh):
//   docker exec -i -e REMOTE_URI="..." MaliVerse-Database \
//       mongosh "mongodb://localhost:27017/intelliradar" --quiet < sync_to_remote.js
//
// Env:
//   REMOTE_URI  (required)  full mongodb:// URI of the destination
//   DRY         (optional)  if "1", only count what WOULD be pushed, write nothing
//
// Strategy is stateless: each run reads the current high-water mark directly
// from the remote, then upserts local docs at/after it. A failed run self-heals
// on the next run. Documents are matched by _id (replaceOne upsert).

const REMOTE_URI = (typeof process !== "undefined" && process.env && process.env.REMOTE_URI) || "";
const DRY = (typeof process !== "undefined" && process.env && process.env.DRY) === "1";
const DBNAME = "intelliradar";
const BATCH = 1000;

if (!REMOTE_URI) { print("ERROR: REMOTE_URI env not set"); quit(1); }

// mode:
//   "id"   append-only table  -> watermark = max remote _id (ObjectId, monotonic, always present)
//   "ts"   mutable table       -> watermark = max remote <f>  (catches in-place updates)
//   "full" tiny table          -> re-upsert every document each run
const PLAN = [
  { c: "intelliradar_analysis", mode: "id" },
  { c: "intelliradar_content",  mode: "id" },
  // links & threat get edited in place but have no reliable modified-time field,
  // so a watermark can't detect those edits — re-upsert the whole table each run.
  { c: "intelliradar_links",    mode: "full" },
  { c: "intelliradar_threat",   mode: "full" },
  { c: "login_history",         mode: "id" },
  // append-only, but rescans overwrite rows in place and stamp updated_at:
  // "edits" re-sends rows whose updated_at is at/after the remote's newest one
  { c: "pyguard_details",       mode: "id", edits: "updated_at" },
  { c: "skillguard_details",    mode: "id" },
  { c: "pyguard_threats",       mode: "ts", f: "updated_at" },
  { c: "skillguard_threats",    mode: "ts", f: "updated_at" },
  { c: "intelliradar_tasks",    mode: "ts", f: "updated_at" },
  { c: "pyguard_tasks",         mode: "ts", f: "timestamp" },
  { c: "skillguard_tasks",      mode: "ts", f: "timestamp" },
  // vulnerability feed (OSV + Snyk, added 2026-09-09): upserted in place by vuln_id -> full
  { c: "vuln_advisories",       mode: "full" },
  { c: "vuln_tasks",            mode: "full" },
  { c: "userdetect_details",    mode: "full" },
  { c: "userdetect_uploads",    mode: "full" },
  { c: "users",                 mode: "full" },
  { c: "articles",              mode: "full" },
];

function ts() { return new Date().toISOString().replace("T", " ").substring(0, 19); }
function pad(s, n) { s = String(s); while (s.length < n) s += " "; return s.substring(0, n); }

const localDb = db.getSiblingDB(DBNAME);
let remoteDb;
try {
  remoteDb = new Mongo(REMOTE_URI).getDB(DBNAME);
  remoteDb.runCommand({ ping: 1 });
} catch (e) {
  print("ERROR: cannot connect to remote: " + e);
  quit(2);
}

function watermarkQuery(rcol, p) {
  // returns { q, label }
  if (p.mode === "full") return { q: {}, label: "all" };
  const field = (p.mode === "id") ? "_id" : p.f;
  const proj = {}; proj[field] = 1;
  const sort = {}; sort[field] = -1;
  const top = rcol.find({}, proj).sort(sort).limit(1).toArray();
  if (!top.length || top[0][field] == null) return { q: {}, label: field + " (remote empty -> full)" };
  const v = top[0][field];
  const q = {};
  // append-only: strictly greater (new inserts only).
  // mutable: >= so a doc updated exactly at the boundary is not skipped (upsert is idempotent).
  q[field] = (p.mode === "id") ? { $gt: v } : { $gte: v };
  return { q: q, label: field + (p.mode === "id" ? " > " : " >= ") + v };
}

function pushCursor(lcol, rcol, query) {
  const cur = lcol.find(query);
  let ops = [], n = 0;
  while (cur.hasNext()) {
    const d = cur.next();
    ops.push({ replaceOne: { filter: { _id: d._id }, replacement: d, upsert: true } });
    if (ops.length >= BATCH) { rcol.bulkWrite(ops, { ordered: false }); n += ops.length; ops = []; }
  }
  if (ops.length) { rcol.bulkWrite(ops, { ordered: false }); n += ops.length; }
  return n;
}

print("[" + ts() + "] sync " + (DRY ? "(DRY-RUN) " : "") + "start -> " +
      REMOTE_URI.replace(/:\/\/[^@]*@/, "://***@"));
let grand = 0, failed = 0;
for (const p of PLAN) {
  const lcol = localDb.getCollection(p.c);
  const rcol = remoteDb.getCollection(p.c);
  try {
    const wm = watermarkQuery(rcol, p);
    let n;
    if (DRY) {
      n = lcol.countDocuments(wm.q);
    } else {
      n = pushCursor(lcol, rcol, wm.q);
    }
    grand += n;
    print("  " + pad(p.c, 24) + (DRY ? "would push " : "+") + pad(n, 8) + " [" + p.mode + ": " + wm.label + "]");
    if (p.edits) {
      // second pass: in-place edits (needs a partial index on <edits> both sides)
      const f = p.edits, proj = {}, sort = {}, has = {};
      proj[f] = 1; sort[f] = -1; has[f] = { $exists: true };
      const top = rcol.find(has, proj).sort(sort).limit(1).toArray();
      const q = {}; q[f] = top.length ? { $gte: top[0][f] } : { $exists: true };
      const m = DRY ? lcol.countDocuments(q) : pushCursor(lcol, rcol, q);
      grand += m;
      print("  " + pad(p.c, 24) + (DRY ? "would push " : "+") + pad(m, 8) + " [edits: " + f +
            (top.length ? " >= " + top[0][f] : " (all edited)") + "]");
    }
  } catch (e) {
    failed++;
    print("  " + pad(p.c, 24) + "ERROR: " + e);
  }
}
print("[" + ts() + "] sync done. " + (DRY ? "would upsert " : "upserted ") + grand +
      " docs; " + failed + " collection(s) failed.");
quit(failed > 0 ? 3 : 0);

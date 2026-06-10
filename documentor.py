"""
DB Documenter — Reverse-engineer a SQL Server database into
ER diagrams + AI-generated documentation.
Pipeline:
1. EXTRACT 2. ANALYZE - tables, columns, PKs, FKs, indexes, procs, views, functions, dependencies
- send each proc/view to Claude API for detailed explanation
3. GENERATE - Mermaid ER diagram, dependency graph, per-object markdown docs,
and a combined DATABASE_DOCUMENTATION.md
Usage:
export ANTHROPIC_API_KEY=sk-ant-...
python db_documenter.py --server localhost --database MyDB --user sa --password 'YourPass'
Resume-safe: already-analyzed procs are skipped (cached in output/.cache/).
"""
import argparse
import json
import os
import re
import sys
import time
from pathlib import Path
import pyodbc
from anthropic import Anthropic
# ---------------------------------------------------------------------------
# 1. EXTRACTION
# ---------------------------------------------------------------------------
QUERIES = {
"tables_columns": """
SELECT s.name AS schema_name, t.name AS table_name, c.name AS column_name,
ty.name AS data_type, c.max_length, c.precision, c.scale,
c.is_nullable, c.is_identity,
ISNULL(dc.definition, '') AS default_value,
c.column_id
FROM sys.tables t
JOIN sys.schemas s ON t.schema_id = s.schema_id
JOIN sys.columns c ON t.object_id = c.object_id
JOIN sys.types ty ON c.user_type_id = ty.user_type_id
LEFT JOIN sys.default_constraints dc ON c.default_object_id = dc.object_id
ORDER BY s.name, t.name, c.column_id
""",
"primary_keys": """
SELECT s.name AS schema_name, t.name AS table_name, c.name AS column_name
FROM sys.tables t
JOIN sys.schemas s ON t.schema_id = s.schema_id
JOIN sys.indexes i ON t.object_id = i.object_id AND i.is_primary_key = 1
JOIN sys.index_columns ic ON i.object_id = ic.object_id AND i.index_id = ic.index_id
JOIN sys.columns c ON ic.object_id = c.object_id AND ic.column_id = c.column_id
""",
"foreign_keys": """
SELECT fk.name AS fk_name,
sp.name AS parent_schema, tp.name AS parent_table, cp.name AS parent_column,
sr.name AS ref_schema, tr.name AS ref_table, cr.name AS ref_column
FROM sys.foreign_keys fk
JOIN sys.foreign_key_columns fkc ON fk.object_id = fkc.constraint_object_id
JOIN sys.tables tp ON fkc.parent_object_id = tp.object_id
JOIN sys.schemas sp ON tp.schema_id = sp.schema_id
JOIN sys.columns cp ON fkc.parent_object_id = cp.object_id AND fkc.parent_column_id =
JOIN sys.tables tr ON fkc.referenced_object_id = tr.object_id
JOIN sys.schemas sr ON tr.schema_id = sr.schema_id
JOIN sys.columns cr ON fkc.referenced_object_id = cr.object_id AND fkc.referenced_col
""",
"row_counts": """
SELECT s.name AS schema_name, t.name AS table_name, SUM(p.rows) AS row_count
FROM sys.tables t
JOIN sys.schemas s ON t.schema_id = s.schema_id
JOIN sys.partitions p ON t.object_id = p.object_id AND p.index_id IN (0, 1)
GROUP BY s.name, t.name
""",
"modules": """
SELECT s.name AS schema_name, o.name AS object_name,
o.type AS object_type, -- P = proc, V = view, FN/IF/TF = functions, TR = tri
m.definition
FROM sys.sql_modules m
JOIN sys.objects o ON m.object_id = o.object_id
JOIN sys.schemas s ON o.schema_id = s.schema_id
WHERE o.type IN ('P', 'V', 'FN', 'IF', 'TF', 'TR')
ORDER BY o.type, s.name, o.name
""",
"proc_params": """
SELECT s.name AS schema_name, o.name AS proc_name, p.name AS param_name,
ty.name AS data_type, p.is_output
FROM sys.parameters p
JOIN sys.objects o ON p.object_id = o.object_id
JOIN sys.schemas s ON o.schema_id = s.schema_id
JOIN sys.types ty ON p.user_type_id = ty.user_type_id
WHERE o.type = 'P'
ORDER BY o.name, p.parameter_id
""",
"dependencies": """
SELECT DISTINCT
ss.name AS referencing_schema, o.name AS referencing_object, o.type AS referen
ISNULL(d.referenced_schema_name, 'dbo') AS referenced_schema,
d.referenced_entity_name AS referenced_object
FROM sys.sql_expression_dependencies d
JOIN sys.objects o ON d.referencing_id = o.object_id
JOIN sys.schemas ss ON o.schema_id = ss.schema_id
WHERE d.referenced_id IS NOT NULL OR d.referenced_entity_name IS NOT NULL
""",
"cross_db_dependencies": """
SELECT DISTINCT
ss.name AS referencing_schema, o.name AS referencing_object,
d.referenced_server_name, d.referenced_database_name,
ISNULL(d.referenced_schema_name, 'dbo') AS referenced_schema,
d.referenced_entity_name AS referenced_object
FROM sys.sql_expression_dependencies d
JOIN sys.objects o ON d.referencing_id = o.object_id
JOIN sys.schemas ss ON o.schema_id = ss.schema_id
WHERE d.referenced_database_name IS NOT NULL
OR d.referenced_server_name IS NOT NULL
""",
"synonyms": """
SELECT s.name AS schema_name, sy.name AS synonym_name, sy.base_object_name
FROM sys.synonyms sy
JOIN sys.schemas s ON sy.schema_id = s.schema_id
""",
"linked_servers": """
SELECT name, product, provider, data_source, catalog
FROM sys.servers
WHERE is_linked = 1
""",
}
# Queries that may fail due to permissions or missing components — run best-effort.
OPTIONAL_QUERIES = {
"external_data_sources": """
SELECT name, type_desc, location FROM sys.external_data_sources
""",
"agent_jobs": """
SELECT j.name AS job_name, j.enabled, js.step_id, js.step_name,
js.subsystem, js.command, js.database_name
FROM msdb.dbo.sysjobs j
JOIN msdb.dbo.sysjobsteps js ON j.job_id = js.job_id
ORDER BY j.name, js.step_id
""",
"ssis_packages": """
SELECT f.name AS folder_name, pr.name AS project_name, p.name AS package_name
FROM SSISDB.catalog.packages p
JOIN SSISDB.catalog.projects pr ON p.project_id = pr.project_id
JOIN SSISDB.catalog.folders f ON pr.folder_id = f.folder_id
""",
}
# Patterns inside T-SQL definitions that indicate external/upstream data access
UPSTREAM_PATTERNS = {
"OPENQUERY": re.compile(r"OPENQUERY\s*\(\s*(\[?[\w$.\- ]+\]?)", re.IGNORECASE),
"OPENROWSET": re.compile(r"OPENROWSET\s*\(", re.IGNORECASE),
"OPENDATASOURCE": re.compile(r"OPENDATASOURCE\s*\(", re.IGNORECASE),
"BULK INSERT": re.compile(r"BULK\s+INSERT\s+(\[?[\w.\]]+\]?)", re.IGNORECASE),
"Four-part name": re.compile(r"(?:FROM|JOIN|INTO|UPDATE|MERGE)\s+(\[?[\w$\-]+\]?\.\[?[\w$
"xp_cmdshell": re.compile(r"xp_cmdshell", re.IGNORECASE),
}
TYPE_NAMES = {"P": "Stored Procedure", "V": "View", "FN": "Scalar Function",
"IF": "Inline TVF", "TF": "Table-Valued Function", "TR": "Trigger"}
def connect(server, database, user, password, driver):
conn_str = (
f"DRIVER={{{driver}}};SERVER={server};DATABASE={database};"
f"UID={user};PWD={password};TrustServerCertificate=yes;"
)
return pyodbc.connect(conn_str)
def rows_to_dicts(cursor):
cols = [c[0] for c in cursor.description]
return [dict(zip(cols, row)) for row in cursor.fetchall()]
def extract_metadata(conn):
print("[1/3] Extracting metadata from database...")
meta = {}
cur = conn.cursor()
for name, sql in QUERIES.items():
cur.execute(sql)
meta[name] = rows_to_dicts(cur)
print(f" - {name}: {len(meta[name])} rows")
for name, sql in OPTIONAL_QUERIES.items():
try:
cur.execute(sql)
meta[name] = rows_to_dicts(cur)
print(f" - {name}: {len(meta[name])} rows")
except Exception as e:
meta[name] = []
print(f" - {name}: skipped ({str(e).splitlines()[0][:80]})")
meta["upstream_hits"] = scan_upstream_patterns(meta)
meta["entry_point_tables"] = find_entry_point_tables(meta)
print(f" - upstream_hits: {len(meta['upstream_hits'])} matches in code")
print(f" - entry_point_tables: {len(meta['entry_point_tables'])} tables with no interna
return meta
def scan_upstream_patterns(meta):
"""Scan all module definitions + agent job commands for external-access patterns."""
hits = []
sources = [(f"{m['schema_name']}.{m['object_name']}", m["definition"] or "")
for m in meta["modules"]]
sources += [(f"AgentJob: {j['job_name']} step {j['step_id']}", j["command"] or "")
for j in meta.get("agent_jobs", [])]
for obj_name, code in sources:
for label, pattern in UPSTREAM_PATTERNS.items():
for m in pattern.finditer(code):
detail = m.group(1) if m.groups() else ""
hits.append({"object": obj_name, "pattern": label, "detail": detail.strip()})
return hits
def find_entry_point_tables(meta):
"""Tables never referenced by any proc/view/function — likely loaded by an
external process (ETL tool, app layer, SSIS, API)."""
all_tables = {(r["schema_name"], r["table_name"]) for r in meta["tables_columns"]}
referenced = {(d["referenced_schema"], d["referenced_object"])
for d in meta["dependencies"]}
counts = {(r["schema_name"], r["table_name"]): r["row_count"]
for r in meta["row_counts"]}
orphans = sorted(all_tables - referenced)
return [{"schema_name": s, "table_name": t, "row_count": counts.get((s, t), 0)}
for s, t in orphans]
# ---------------------------------------------------------------------------
# 2. AI ANALYSIS
# ---------------------------------------------------------------------------
ANALYSIS_PROMPT = """You are a senior database architect documenting a legacy SQL Server data
Analyze this {obj_type} and respond in markdown with exactly these sections:
## Purpose
One-paragraph plain-English summary of what it does and why it likely exists.
## Parameters
Table of params: name, type, direction, inferred meaning. (Write "None" if not applicable.)
## Tables Read
List with what data is read and why.
## Tables Written
List with INSERT/UPDATE/DELETE/MERGE and what changes.
## Logic Walkthrough
Step-by-step explanation of the flow, including branches, loops, transactions, error handling
## Business Rules
Bullet list of business rules embedded in the code.
## Upstream / External Data Sources
List any external systems this code pulls data FROM or receives data from:
linked servers, four-part names (server.db.schema.table), OPENQUERY/OPENROWSET,
BULK INSERT files, cross-database references, staging tables that look externally
loaded (e.g., SAP, C2A, ECA/DSA-style naming). For each, state the source system
(inferred from naming if needed) and what data flows in. Write "None detected" if none.
## Risks & Observations
Potential bugs, missing error handling, performance concerns, hardcoded values, SQL injection
Object: {schema}.{name}
Definition:
```sql
{definition}
```"""
def analyze_object(client, model, obj, cache_dir):
key = f"{obj['schema_name']}.{obj['object_name']}".replace("/", "_")
cache_file = cache_dir / f"{key}.md"
if cache_file.exists():
print(f" - {key} (cached, skipping)")
return cache_file.read_text()
obj_type = TYPE_NAMES.get(obj["object_type"].strip(), obj["object_type"])
definition = obj["definition"] or ""
# Truncate extremely long definitions to stay within limits
if len(definition) > 150_000:
definition = definition[:150_000] + "\n-- [TRUNCATED]"
prompt = ANALYSIS_PROMPT.format(
obj_type=obj_type, schema=obj["schema_name"],
name=obj["object_name"], definition=definition,
)
for attempt in range(3):
try:
resp = client.messages.create(
model=model,
max_tokens=4000,
messages=[{"role": "user", "content": prompt}],
)
text = resp.content[0].text
cache_file.write_text(text)
print(f" - {key} analyzed ({len(definition)} chars)")
return text
except Exception as e:
wait = 10 * (attempt + 1)
print(f" ! {key} failed ({e}), retrying in {wait}s...")
time.sleep(wait)
print(f" ! {key} FAILED after retries — skipping")
return f"_Analysis failed for {key}._"
def analyze_all(meta, model, cache_dir):
print("[2/3] Analyzing objects with Claude API...")
client = Anthropic() # uses ANTHROPIC_API_KEY env var
analyses = {}
modules = meta["modules"]
for i, obj in enumerate(modules, 1):
key = f"{obj['schema_name']}.{obj['object_name']}"
print(f" [{i}/{len(modules)}]", end=" ")
analyses[key] = {
"type": TYPE_NAMES.get(obj["object_type"].strip(), obj["object_type"]),
"analysis": analyze_object(client, model, obj, cache_dir),
}
return analyses
time.sleep(1) # gentle rate limiting
# ---------------------------------------------------------------------------
# 3. GENERATION
# ---------------------------------------------------------------------------
def sanitize(name):
return re.sub(r"[^A-Za-z0-9_]", "_", name)
def build_er_mermaid(meta):
"""Generate a Mermaid erDiagram from tables, columns, PKs, FKs."""
pks = {(r["schema_name"], r["table_name"], r["column_name"])
for r in meta["primary_keys"]}
fk_cols = {(r["parent_schema"], r["parent_table"], r["parent_column"])
for r in meta["foreign_keys"]}
tables = {}
for r in meta["tables_columns"]:
tables.setdefault((r["schema_name"], r["table_name"]), []).append(r)
lines = ["erDiagram"]
for (schema, table), cols in tables.items():
tname = sanitize(f"{schema}_{table}") if schema != "dbo" else sanitize(table)
lines.append(f" {tname} {{")
for c in cols:
keys = []
if (schema, table, c["column_name"]) in pks:
keys.append("PK")
if (schema, table, c["column_name"]) in fk_cols:
keys.append("FK")
keytag = " " + ",".join(keys) if keys else ""
dtype = sanitize(c["data_type"])
lines.append(f" {dtype} {sanitize(c['column_name'])}{keytag}")
lines.append(" }")
seen = set()
for fk in meta["foreign_keys"]:
p = sanitize(fk["parent_table"]) if fk["parent_schema"] == "dbo" else sanitize(f"{fk[
r = sanitize(fk["ref_table"]) if fk["ref_schema"] == "dbo" else sanitize(f"{fk['ref_s
rel = (r, p)
if rel in seen:
continue
seen.add(rel)
lines.append(f' return "\n".join(lines)
{r} ||--o{{ {p} : "{sanitize(fk["parent_column"])}"')
def build_dependency_mermaid(meta):
"""Generate a Mermaid flowchart of proc/view -> table dependencies."""
table_names = {(r["schema_name"], r["table_name"]) for r in meta["tables_columns"]}
lines = ["flowchart LR"]
seen_edges, seen_nodes = set(), set()
for d in meta["dependencies"]:
src = sanitize(f"{d['referencing_schema']}_{d['referencing_object']}")
dst = sanitize(f"{d['referenced_schema']}_{d['referenced_object']}")
if (src, dst) in seen_edges or src == dst:
continue
seen_edges.add((src, dst))
if src not in seen_nodes:
rtype = d["referencing_type"].strip()
shape = f'{src}[["{d["referencing_object"]}"]]' if rtype == "P" else f'{src}["{d[
lines.append(f" {shape}")
seen_nodes.add(src)
if dst not in seen_nodes:
is_table = (d["referenced_schema"], d["referenced_object"]) in table_names
shape = f'{dst}[("{d["referenced_object"]}")]' if is_table else f'{dst}["{d["refe
lines.append(f" {shape}")
seen_nodes.add(dst)
lines.append(f" {src} --> {dst}")
return "\n".join(lines)
def build_lineage_mermaid(meta):
"""Data lineage: external servers/databases -> objects in this DB."""
lines = ["flowchart LR", ' subgraph EXTERNAL["External / Upstream"]']
ext_nodes, edges = {}, []
# Linked servers
for ls in meta.get("linked_servers", []):
nid = "LS_" + sanitize(ls["name"])
ext_nodes[nid] = f'{nid}[("Linked: {ls["name"]}<br/>{ls.get("data_source") or ""}")]'
# Cross-database references
for d in meta.get("cross_db_dependencies", []):
src = d.get("referenced_server_name") or ""
db = d.get("referenced_database_name") or ""
label = f"{src}.{db}".strip(".")
if not label:
continue
nid = "XDB_" + sanitize(label)
ext_nodes[nid] = f'{nid}[("DB: {label}")]'
tgt = sanitize(f"{d['referencing_schema']}_{d['referencing_object']}")
edges.append((nid, tgt, d["referencing_object"]))
# Synonyms pointing outside (3+ part base names)
for sy in meta.get("synonyms", []):
base = sy["base_object_name"].replace("[", "").replace("]", "")
parts = base.split(".")
if len(parts) >= 3: # crosses a database boundary
label = ".".join(parts[:-2])
nid = "SYN_" + sanitize(label)
ext_nodes[nid] = f'{nid}[("DB: {label}")]'
tgt = "SYNOBJ_" + sanitize(sy["synonym_name"])
edges.append((nid, tgt, sy["synonym_name"]))
# Upstream code patterns (OPENQUERY targets, four-part names)
for h in meta.get("upstream_hits", []):
if h["pattern"] in ("OPENQUERY", "Four-part name") and h["detail"]:
root = h["detail"].replace("[", "").replace("]", "").split(".")[0]
nid = "SRC_" + sanitize(root)
ext_nodes[nid] = f'{nid}[("{root}")]'
tgt = sanitize(h["object"].replace(".", "_").replace(":", "_").replace(" ", "_"))
edges.append((nid, tgt, h["object"]))
for n in ext_nodes.values():
lines.append(f" {n}")
lines.append(" end")
seen_tgt, seen_edge = set(), set()
for src, tgt, tgt_label in edges:
if tgt not in seen_tgt:
lines.append(f' {tgt}[["{tgt_label}"]]')
seen_tgt.add(tgt)
if (src, tgt) not in seen_edge:
lines.append(f" {src} --> {tgt}")
seen_edge.add((src, tgt))
if not ext_nodes:
lines.append(' lines.append(' return "\n".join(lines)
NOTE["No external sources detected via linked servers,')
cross-DB references, synonyms, or code patterns."]')
def build_upstream_report(meta):
out = ["# Upstream / External Data Sources\n"]
ls = meta.get("linked_servers", [])
out.append(f"## Linked Servers ({len(ls)})\n")
if ls:
out.append("| Name | Product | Provider | Data Source |")
out.append("|---|---|---|---|")
for r in ls:
out.append(f"| {r['name']} | {r.get('product') or ''} | {r.get('provider') or ''}
else:
out.append("_None._")
xdb = meta.get("cross_db_dependencies", [])
out.append(f"\n## Cross-Database / Cross-Server References ({len(xdb)})\n")
if xdb:
out.append("| Referencing Object | Server | Database | Referenced Object |")
out.append("|---|---|---|---|")
for r in xdb:
out.append(f"| {r['referencing_schema']}.{r['referencing_object']} | {r.get('refe
else:
out.append("_None._")
syn = meta.get("synonyms", [])
out.append(f"\n## Synonyms ({len(syn)})\n")
if syn:
out.append("| Synonym | Points To |")
out.append("|---|---|")
for r in syn:
out.append(f"| {r['schema_name']}.{r['synonym_name']} | {r['base_object_name']} |
else:
out.append("_None._")
hits = meta.get("upstream_hits", [])
out.append(f"\n## External-Access Patterns in Code ({len(hits)})\n")
if hits:
out.append("| Object | Pattern | Target |")
out.append("|---|---|---|")
for h in hits:
out.append(f"| {h['object']} | {h['pattern']} | {h['detail']} |")
else:
out.append("_None detected._")
jobs = meta.get("agent_jobs", [])
out.append(f"\n## SQL Agent Job Steps ({len(jobs)})\n")
if jobs:
out.append("| Job | Step | Subsystem | Target DB |")
out.append("|---|---|---|---|")
for j in jobs:
out.append(f"| {j['job_name']} | {j['step_id']}. {j['step_name']} | {j['subsystem
else:
out.append("_None visible (msdb access may be restricted)._")
pkgs = meta.get("ssis_packages", [])
out.append(f"\n## SSIS Packages ({len(pkgs)})\n")
if pkgs:
out.append("| Folder | Project | Package |")
out.append("|---|---|---|")
for p in pkgs:
out.append(f"| {p['folder_name']} | {p['project_name']} | {p['package_name']} |")
else:
out.append("_None visible (SSISDB absent or restricted)._")
ept = meta.get("entry_point_tables", [])
out.append(f"\n## Likely Externally-Loaded Tables ({len(ept)})\n")
out.append("Tables referenced by **no** proc/view/function in this database —")
out.append("data probably arrives via an external ETL tool, application layer, or API.")
out.append("Confirm each with the integration team.\n")
if ept:
out.append("| Table | Rows |")
out.append("|---|---|")
for t in ept:
out.append(f"| {t['schema_name']}.{t['table_name']} | {t['row_count']} |")
else:
out.append("_None — every table is touched by internal code._")
return "\n".join(out)
counts = {r["schema_name"] + "." + r["table_name"]: r["row_count"]
for r in meta["row_counts"]}
tables = {}
for r in meta["tables_columns"]:
tables.setdefault(f"{r['schema_name']}.{r['table_name']}", []).append(r)
out = ["# Schema Overview\n", f"Total tables: {len(tables)}\n"]
out.append("| Table | Columns | Rows |")
out.append("|---|---|---|")
for t, cols in sorted(tables.items()):
out.append(f"| {t} | {len(cols)} | {counts.get(t, 'n/a')} |")
return "\n".join(out)
def generate_docs(meta, analyses, out_dir):
print("[3/3] Generating documentation...")
out_dir.mkdir(parents=True, exist_ok=True)
procs_dir = out_dir / "objects"
procs_dir.mkdir(exist_ok=True)
er = build_er_mermaid(meta)
(out_dir / "er_diagram.mmd").write_text(er)
dep = build_dependency_mermaid(meta)
(out_dir / "dependency_graph.mmd").write_text(dep)
lineage = build_lineage_mermaid(meta)
(out_dir / "upstream_lineage.mmd").write_text(lineage)
upstream = build_upstream_report(meta)
(out_dir / "upstream_sources.md").write_text(upstream)
overview = build_schema_overview(meta)
(out_dir / "schema_overview.md").write_text(overview)
# Per-object docs
for key, info in analyses.items():
fname = sanitize(key) + ".md"
(procs_dir / fname).write_text(f"# {key} ({info['type']})\n\n{info['analysis']}")
# Combined master doc
master = ["# Database Documentation\n",
"_Auto-generated by db_documenter.py_\n",
"## ER Diagram\n", "```mermaid", er, "```\n",
"## Upstream Data Lineage\n", "```mermaid", lineage, "```\n",
"## Object Dependency Graph\n", "```mermaid", dep, "```\n",
upstream, "\n---\n",
overview, "\n---\n", "# Object Documentation\n"]
for key, info in sorted(analyses.items()):
master.append(f"\n## {key} ({info['type']})\n")
master.append(info["analysis"])
master.append("\n---")
(out_dir / "DATABASE_DOCUMENTATION.md").write_text("\n".join(master))
# Raw metadata for reuse (e.g., feeding other tools)
(out_dir / "metadata.json").write_text(json.dumps(meta, indent=2, default=str))
print(f"\nDone. Output in: {out_dir}/")
print(" - DATABASE_DOCUMENTATION.md (everything combined)")
print(" - er_diagram.mmd (paste into mermaid.live)")
print(" - upstream_lineage.mmd (external sources -> this DB)")
print(" - upstream_sources.md (linked servers, jobs, SSIS, patterns)")
print(" - dependency_graph.mmd")
print(" - schema_overview.md")
print(" - objects/*.md print(" - metadata.json (one doc per proc/view/function)")
(raw extracted metadata)")
# ---------------------------------------------------------------------------
def main():
ap = argparse.ArgumentParser(description="SQL Server reverse-engineering documenter")
ap.add_argument("--server", default="localhost")
ap.add_argument("--database", required=True)
ap.add_argument("--user", default="sa")
ap.add_argument("--password", required=True)
ap.add_argument("--driver", default="ODBC Driver 18 for SQL Server")
ap.add_argument("--model", default="claude-sonnet-4-6")
ap.add_argument("--output", default="output")
ap.add_argument("--skip-ai", action="store_true",
help="Only extract metadata + diagrams, no AI analysis")
args = ap.parse_args()
if not args.skip_ai and not os.environ.get("ANTHROPIC_API_KEY"):
sys.exit("Set ANTHROPIC_API_KEY environment variable first (or use --skip-ai).")
out_dir = Path(args.output)
cache_dir = out_dir / ".cache"
cache_dir.mkdir(parents=True, exist_ok=True)
conn = connect(args.server, args.database, args.user, args.password, args.driver)
meta = extract_metadata(conn)
conn.close()
analyses = {}
if not args.skip_ai:
analyses = analyze_all(meta, args.model, cache_dir)
generate_docs(meta, analyses, out_dir)
if __name__ == "__main__":
    main()
// The words of the query language, for highlighting and autocomplete. Pure data.
// Source: docs/spec/query-language.md sections 3 and 7.

export const KEYWORDS = Object.freeze(["and", "or", "not", "in"]);

// Words that are keywords only inside a stage.
export const STAGE_KEYWORDS = Object.freeze(["by", "as", "on", "output", "prefix", "and", "or", "not", "in"]);

// kind: what the stage's arguments are, which drives autocomplete after the name.
//   "aggs"   aggregate functions, then `by` fields
//   "fields" field or column names
//   "expr"   an expression: functions and column names
//   "number" a row count
//   "other"  anything else
export const STAGES = Object.freeze([
  { name: "stats", kind: "aggs", detail: "Aggregate: stats count() as n by field", insert: "stats " },
  { name: "count", kind: "none", detail: "Count matching events", insert: "count" },
  { name: "timechart", kind: "aggs", detail: "Aggregate per time bucket: timechart span=1h count() by field", insert: "timechart span=1h " },
  { name: "top", kind: "fields", detail: "Most frequent values: top 10 field", insert: "top " },
  { name: "rare", kind: "fields", detail: "Least frequent values: rare 10 field", insert: "rare " },
  { name: "sort", kind: "fields", detail: "Order rows: sort -count", insert: "sort " },
  { name: "head", kind: "number", detail: "First n rows", insert: "head " },
  { name: "limit", kind: "number", detail: "First n rows", insert: "limit " },
  { name: "tail", kind: "number", detail: "Last n rows", insert: "tail " },
  { name: "fields", kind: "fields", detail: "Keep (or with - drop) columns", insert: "fields " },
  { name: "table", kind: "fields", detail: "Keep these columns in this order", insert: "table " },
  { name: "rename", kind: "fields", detail: "rename a as b", insert: "rename " },
  { name: "where", kind: "expr", detail: "Keep rows where an expression is true", insert: "where " },
  { name: "eval", kind: "expr", detail: "Add a column: eval name = expression", insert: "eval " },
  { name: "dedup", kind: "fields", detail: "First row per distinct key", insert: "dedup " },
  { name: "lookup", kind: "other", detail: "Join a lookup table: lookup table key", insert: "lookup " },
  { name: "join", kind: "other", detail: "join type=left table on key", insert: "join " },
  { name: "rex", kind: "fields", detail: 'Extract named groups: rex field "(?<name>...)"', insert: "rex " },
  { name: "groupbycount", kind: "fields", detail: "Count by fields, most frequent first", insert: "groupbycount " },
]);

// Accepted short forms (`| sum f`); highlighted as stages, not offered first.
export const STAGE_ALIASES = Object.freeze(["sum", "avg", "min", "max", "dc", "countdistinct", "percentile", "stdev", "var"]);

export const AGGREGATES = Object.freeze([
  { name: "count", detail: "count() events, or count(field) where it exists", insert: "count()" },
  { name: "dc", detail: "Distinct values of a field", insert: "dc(" },
  { name: "sum", detail: "Sum of a numeric field", insert: "sum(" },
  { name: "avg", detail: "Average", insert: "avg(" },
  { name: "min", detail: "Smallest value", insert: "min(" },
  { name: "max", detail: "Largest value", insert: "max(" },
  { name: "p50", detail: "Median", insert: "p50(" },
  { name: "p90", detail: "90th percentile", insert: "p90(" },
  { name: "p95", detail: "95th percentile", insert: "p95(" },
  { name: "p99", detail: "99th percentile", insert: "p99(" },
  { name: "percentile", detail: "percentile(field, n)", insert: "percentile(" },
  { name: "median", detail: "Median", insert: "median(" },
  { name: "values", detail: "Up to 100 distinct values", insert: "values(" },
  { name: "first", detail: "Value from the earliest event", insert: "first(" },
  { name: "last", detail: "Value from the latest event", insert: "last(" },
  { name: "earliest", detail: "Earliest event time", insert: "earliest()" },
  { name: "latest", detail: "Latest event time", insert: "latest()" },
  { name: "stdev", detail: "Sample standard deviation", insert: "stdev(" },
  { name: "var", detail: "Sample variance", insert: "var(" },
  { name: "mode", detail: "Most frequent value", insert: "mode(" },
]);

export const FUNCTIONS = Object.freeze([
  { name: "if", detail: "if(condition, then, else)" },
  { name: "case", detail: "case(c1, v1, c2, v2, default)" },
  { name: "coalesce", detail: "First value that is not null" },
  { name: "isnull", detail: "True when the value is missing" },
  { name: "in", detail: "in(x, a, b, ...)" },
  { name: "lower", detail: "Lower case" },
  { name: "upper", detail: "Upper case" },
  { name: "len", detail: "Length of a string" },
  { name: "concat", detail: "Join strings" },
  { name: "contains", detail: "contains(s, sub)" },
  { name: "startswith", detail: "startswith(s, prefix)" },
  { name: "endswith", detail: "endswith(s, suffix)" },
  { name: "match", detail: "match(s, regex)" },
  { name: "extract", detail: "First capture group: extract(s, regex)" },
  { name: "replace", detail: "replace(s, regex, replacement)" },
  { name: "split", detail: "split(s, separator)" },
  { name: "substr", detail: "substr(s, start, length)" },
  { name: "trim", detail: "Remove surrounding spaces" },
  { name: "tonumber", detail: "Parse a number" },
  { name: "tostring", detail: "Format as text" },
  { name: "round", detail: "round(x, places)" },
  { name: "abs", detail: "Absolute value" },
  { name: "floor", detail: "Round down" },
  { name: "ceil", detail: "Round up" },
  { name: "cidrmatch", detail: "cidrmatch(cidr, ip)" },
  { name: "is_private_ip", detail: "True for private address ranges" },
  { name: "now", detail: "The current time" },
  { name: "strftime", detail: "strftime(time, format)" },
  { name: "time_bucket", detail: 'time_bucket(time, "5m")' },
  { name: "to_epoch", detail: "Time as seconds since 1970" },
  { name: "urlencode", detail: "Percent-encode" },
  { name: "urldecode", detail: "Percent-decode" },
  { name: "base64_decode", detail: "Decode base64" },
  { name: "sha256", detail: "SHA-256 hex digest" },
  { name: "md5", detail: "MD5 hex digest" },
  { name: "entropy", detail: "Shannon entropy, bits per character" },
  { name: "json_extract", detail: 'json_extract(s, "a.b")' },
  { name: "mvcount", detail: "Number of values in a multi-valued column" },
  { name: "mvjoin", detail: "mvjoin(field, separator)" },
  { name: "mvindex", detail: "mvindex(field, i)" },
  { name: "toscalar", detail: "First cell of a table" },
  { name: "lookuptable", detail: 'lookuptable("name", "column")' },
]);

const STAGE_BY_NAME = new Map(STAGES.map((stage) => [stage.name, stage]));
const STAGE_NAMES = new Set(STAGES.map((stage) => stage.name).concat(STAGE_ALIASES));
const AGG_NAMES = new Set(AGGREGATES.map((a) => a.name).concat(["countdistinct", "distinct_count"]));
const FUNC_NAMES = new Set(FUNCTIONS.map((f) => f.name));

export function isStage(word) {
  return STAGE_NAMES.has(String(word).toLowerCase());
}

export function stageInfo(word) {
  const name = String(word).toLowerCase();
  if (STAGE_BY_NAME.has(name)) return STAGE_BY_NAME.get(name);
  if (STAGE_ALIASES.includes(name)) return { name, kind: "fields" };
  return null;
}

// True for an aggregate or expression function name, including dotted aliases such as
// math.abs and regex.is_match.
export function isFunction(word) {
  const name = String(word).toLowerCase();
  return AGG_NAMES.has(name) || FUNC_NAMES.has(name) || /^(math|num|regex|str|arr)\.[a-z_]+$/.test(name);
}

// Stages whose result is a table, not events (docs/spec/query-language.md section 3).
export const TRANSFORMING_STAGES = Object.freeze(["stats", "count", "timechart", "top", "rare", "groupbycount"].concat(STAGE_ALIASES));

// Fields most security searches start from, offered before any results are loaded.
export const COMMON_FIELDS = Object.freeze([
  "_type",
  "_index",
  "_time",
  "ecs.event.action",
  "ecs.event.outcome",
  "ecs.event.provider",
  "ecs.user.name",
  "ecs.user.email",
  "ecs.source.ip",
  "ecs.source.geo.country_iso_code",
  "ecs.cloud.account.id",
  "ecs.cloud.region",
  "ecs.resource.name",
  "ecs.error.code",
  "ecs.user_agent.original",
]);

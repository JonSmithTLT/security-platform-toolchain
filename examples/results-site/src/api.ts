/** What the site's own server answers. server.mjs makes these from SPT's answers and files. */
export type Problem = { code: string; message: string };
export type Part<T> = { data: T; error: null } | { data: null; error: Problem };
export type Gap = { code: string; message: string };
export type Scale = { score: number; why: string; basis: "computed" | "guess" | "asked" };
export type Haste = "emergency" | "soon" | "normal" | "none";

export type BugRow = {
  key: string;
  title: string;
  kind: string;
  function: string | null;
  place: string | null;
  haste: Haste;
  bad: Scale;
  easy: Scale;
};

export type Overview = {
  program: Part<{ name: string; sha256: string; size: number; functions: number; verdict: string; headline: string }>;
  replay: Part<{ inputs: number; crashed: number }>;
  store: Part<{ cursor: number }>;
  search: Part<{ state: string; collections: string[]; gaps: Gap[] }>;
  source: Part<{ state: string }>;
  repository: Part<{ repository: string; commit: string; branch: string | null } | null>;
  look: { cursor: number; at: string; changed: number } | null;
  bugs: BugRow[];
};

export type Link = { kind: string; where: string; collection: string; certainty: string; because: string[] };

export type Bug = {
  key: string;
  merged_from: string[];
  record: {
    what: {
      title: string;
      kind: string;
      message: string;
      cwe: string[];
      function: string | null;
      location: { file: string; line_start: number } | null;
      memory: { requested_bytes: number | null; committed_bytes: number | null; measured_on: string | null } | null;
      size_choosers: { function: string; file: string; line_start: number }[];
      source: string | null;
    };
    triage: { found_by: string };
    reachability: { verdict: string };
    scores: { bad: Scale; easy: Scale };
    so_what: { haste: Haste; line: string };
    not_known: Gap[];
  };
  replays: Part<{ input: string; sha256: string; status: string; log: string; report: string; command: string }[]>;
  history: Part<
    { what: string; from: Haste | null; to: Haste | null; at: string; who: string; why: string | null; label: string | null }[]
  >;
  code: Part<{ name: string; address: string; c: string | null; grade: string | null; callers: string[] }>;
  links: Part<{ address: string; gaps: Gap[]; links: Link[] }>;
};

export type Hit = {
  collection: string;
  kind: string;
  name: string;
  address?: string | null;
  path?: string;
  line?: number;
  excerpts: { field: string; text: string }[];
  evidence: string;
};
export type Found = Part<{ status: string; gaps: Gap[]; matched: string; hits: Hit[] }>;

export async function call<T>(path: string, method = "GET"): Promise<T> {
  const reply = await fetch(path, { method });
  const body = await reply.json();
  if (!reply.ok) throw new Error(body.error.message);
  return body as T;
}

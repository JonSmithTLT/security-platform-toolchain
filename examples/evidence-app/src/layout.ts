import type { ElkNode, ElkPoint } from "elkjs/lib/elk-api";
import Elk from "elkjs/lib/elk-api.js";
import workerUrl from "elkjs/lib/elk-worker.min.js?url";

export type Box = { id: string; group?: string | null; fields?: string[] | null };
/** From one box to another, or to one field of it. */
export type Line = { from: string; to: string; field?: string | null };
export type Graph = { boxes: Box[]; lines: Line[] };

type Rectangle = { id: string; x: number; y: number; width: number; height: number };
/** Where everything goes. "lines" has the corners of each line, in the order of the graph's lines. */
export type Layout = { boxes: Rectangle[]; groups: Rectangle[]; lines: ElkPoint[][] };

/** The largest graph that this page is tested with. */
export const TESTED = { boxes: 200, lines: 400 };

// The style sheet uses the same sizes.
export const WIDTH = 170;
export const TITLE = 28;
export const FIELD = 20;
const heightOf = (box: Box) => TITLE + (box.fields?.length ?? 0) * FIELD;

function toElk({ boxes, lines }: Graph): ElkNode {
  const node = (box: Box): ElkNode => ({
    id: `box ${box.id}`,
    width: WIDTH,
    height: heightOf(box),
    // Each field is a place of its own where a line can end.
    ...(box.fields && {
      layoutOptions: { "elk.portConstraints": "FIXED_POS" },
      ports: box.fields.map((field, i) => ({
        id: `field ${box.id} ${field}`,
        x: 0,
        y: TITLE + i * FIELD + FIELD / 2,
        width: 0,
        height: 0,
      })),
    }),
  });
  const groups = Map.groupBy(boxes, (box) => box.group ?? undefined);
  return {
    id: "all",
    layoutOptions: {
      "elk.algorithm": "layered",
      "elk.direction": "RIGHT",
      "elk.edgeRouting": "ORTHOGONAL",
      "elk.hierarchyHandling": "INCLUDE_CHILDREN",
      "elk.json.edgeCoords": "ROOT",
      "elk.layered.spacing.nodeNodeBetweenLayers": "46",
      "elk.spacing.nodeNode": "14",
    },
    children: [...groups].flatMap(([group, members]) =>
      group === undefined
        ? members.map(node)
        : [
            {
              id: `group ${group}`,
              layoutOptions: { "elk.padding": "[top=34,left=14,bottom=14,right=14]" },
              children: members.map(node),
            },
          ],
    ),
    edges: lines.map(({ from, to, field }, i) => ({
      id: `line ${i}`,
      sources: [`box ${from}`],
      targets: [field == null ? `box ${to}` : `field ${to} ${field}`],
    })),
  };
}

function fromElk(root: ElkNode): Layout {
  const layout: Layout = { boxes: [], groups: [], lines: [] };
  const collect = (node: ElkNode, left: number, top: number) => {
    const [x, y] = [left + node.x!, top + node.y!];
    const [kind] = node.id.split(" ", 1);
    const place = { id: node.id.slice(kind.length + 1), x, y, width: node.width!, height: node.height! };
    layout[kind === "box" ? "boxes" : "groups"].push(place);
    node.children?.forEach((child) => collect(child, x, y));
  };
  root.children?.forEach((child) => collect(child, 0, 0));
  for (const edge of root.edges ?? []) {
    const { startPoint, bendPoints = [], endPoint } = edge.sections![0];
    layout.lines[Number(edge.id.slice("line ".length))] = [startPoint, ...bendPoints, endPoint];
  }
  return layout;
}

/** Names what is wrong in the data. ELK's own message has only its names for things. */
function check({ boxes, lines }: Graph) {
  const known = new Map(boxes.map((box) => [box.id, box]));
  if (known.size < boxes.length) {
    const twice = boxes.find((box) => known.get(box.id) !== box)!;
    throw new Error(`Two boxes have the id "${twice.id}".`);
  }
  for (const { from, to, field } of lines) {
    const missing = [from, to].find((id) => !known.has(id));
    if (missing !== undefined) throw new Error(`A line from "${from}" to "${to}" has no box "${missing}".`);
    if (field != null && !known.get(to)!.fields?.includes(field))
      throw new Error(`A line from "${from}" ends at the field "${field}", which "${to}" does not have.`);
  }
}

/**
 * Places a graph in a worker of its own, so that the page goes on answering. ELK alone never answers when its worker
 * can't start or is stopped. This ends each of those with an error.
 */
export async function place(
  graph: Graph,
  { signal, seconds = 30 }: { signal?: AbortSignal; seconds?: number } = {},
) {
  signal?.throwIfAborted();
  check(graph);
  const worker = new Worker(workerUrl);
  let timer: ReturnType<typeof setTimeout> | undefined;
  const failed = new Promise<never>((_, reject) => {
    worker.addEventListener("error", () => reject(new Error("The layout could not start.")));
    signal?.addEventListener("abort", () => reject(new Error("The layout was stopped.")));
    timer = setTimeout(
      () => reject(new Error(`The layout took longer than ${seconds} seconds.`)),
      seconds * 1000,
    );
  });
  try {
    const elk = new Elk({ workerFactory: () => worker });
    return fromElk(await Promise.race([elk.layout(toElk(graph)), failed]));
  } finally {
    clearTimeout(timer);
    worker.terminate();
  }
}

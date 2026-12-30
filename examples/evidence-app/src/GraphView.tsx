import {
  BaseEdge,
  Controls,
  type Edge,
  type EdgeProps,
  Handle,
  type Node,
  type NodeProps,
  Position,
  ReactFlow,
} from "@xyflow/react";
import { version } from "elkjs/package.json";
import { useEffect, useMemo, useRef, useState } from "react";
import { type Graph, type Layout, place, TESTED } from "./layout";

type BoxNode = Node<{ fields?: string[] | null }, "box">;
type CornerEdge = Edge<{ corners: Layout["lines"][number] }, "corners">;

function BoxView({ id, data }: NodeProps<BoxNode>) {
  return (
    <>
      <Handle type="target" position={Position.Left} isConnectable={false} />
      <div className="title" title={id}>
        {id}
      </div>
      {data.fields?.map((field) => (
        <div key={field} className="field" data-field={field}>
          {field}
        </div>
      ))}
      <Handle type="source" position={Position.Right} isConnectable={false} />
    </>
  );
}
const GroupView = ({ id }: NodeProps) => <div className="title">{id.slice("group ".length)}</div>;

/** Draws a line through the corners that the layout gave it. React Flow's own lines do not know about the other boxes. */
const CornerLine = ({ data, markerEnd }: EdgeProps<CornerEdge>) => (
  <BaseEdge path={`M${data!.corners.map(({ x, y }) => `${x},${y}`).join("L")}`} markerEnd={markerEnd} />
);

const nodeTypes = { box: BoxView, group: GroupView };
const edgeTypes = { corners: CornerLine };

function toFlow(graph: Graph, layout: Layout) {
  const fields = new Map(graph.boxes.map((box) => [box.id, box.fields]));
  const nodes: Node[] = [
    ...layout.groups.map(({ id, x, y, ...size }) => ({
      id: `group ${id}`,
      type: "group",
      position: { x, y },
      ...size,
      data: {},
      selectable: false,
      zIndex: -1, // Otherwise it hides the lines inside it.
    })),
    ...layout.boxes.map(({ id, x, y, ...size }) => ({
      id,
      type: "box",
      position: { x, y },
      ...size,
      data: { fields: fields.get(id) },
    })),
  ];
  const edges: CornerEdge[] = graph.lines.map(({ from, to }, i) => ({
    id: String(i),
    source: from,
    target: to,
    type: "corners",
    data: { corners: layout.lines[i] },
    markerEnd: { type: "arrowclosed" },
  }));
  return { nodes, edges };
}

/** One attempt to place the graph and draw it. */
function Drawing({ graph, onAgain }: { graph: Graph; onAgain: () => void }) {
  const stopper = useRef<AbortController>(null);
  const [result, setResult] = useState<{ graph: Graph; layout?: Layout; problem?: string }>();
  // The places of an earlier graph do not fit this one.
  const { layout, problem } = result?.graph === graph ? result : {};
  const [help, setHelp] = useState(false);
  const flow = useMemo(() => layout && toFlow(graph, layout), [graph, layout]);
  useEffect(() => {
    const control = new AbortController();
    let left = false;
    stopper.current = control;
    place(graph, { signal: control.signal }).then(
      (layout) => left || setResult({ graph, layout }),
      (error: Error) => left || setResult({ graph, problem: error.message }),
    );
    return () => {
      left = true;
      control.abort();
    };
  }, [graph]);

  const size = `${graph.boxes.length} boxes, ${graph.lines.length} lines`;
  // It starts at the top left box, or shows all of a small graph.
  const [first] = layout?.boxes.toSorted((a, b) => a.x - b.x || a.y - b.y) ?? [];
  const small = layout?.boxes.every((box) => box.y + box.height < 480);
  return (
    <>
      <div className="bar">
        <button aria-expanded={help} onClick={() => setHelp(!help)}>
          What the lines mean
        </button>
        {!problem && <span role="status">{layout ? size : `Placing ${size}`}</span>}
        {!problem && !layout && <button onClick={() => stopper.current?.abort()}>Stop</button>}
      </div>
      {help && <p>A line goes from a function to one that it calls, or to a field that it writes.</p>}
      {problem && (
        <p role="alert">
          {problem} <button onClick={onAgain}>Try again</button>
        </p>
      )}
      {flow && (
        <div className="graph">
          <ReactFlow
            {...flow}
            nodeTypes={nodeTypes}
            edgeTypes={edgeTypes}
            // The lines keep their corners, so the boxes stay where they are.
            nodesDraggable={false}
            nodesConnectable={false}
            // 200 boxes in one window can't be read. So it starts at full size at the first box, and zooms from there.
            defaultViewport={{ x: 40 - (first?.x ?? 0), y: small ? 20 : 60 - (first?.y ?? 0), zoom: 1 }}
            minZoom={0.02}
            forceColorMode="light"
          >
            <Controls showInteractive={false} />
          </ReactFlow>
        </div>
      )}
      <p>
        Graph layout by <a href="https://github.com/kieler/elkjs">ELK</a>, version {version}, unchanged, under
        the Eclipse Public License 2.0.
      </p>
    </>
  );
}

export default function GraphView({ graph }: { graph: Graph }) {
  const [attempt, setAttempt] = useState(0);
  const [allowed, setAllowed] = useState<Graph>();
  const { boxes, lines } = graph;
  if ((boxes.length > TESTED.boxes || lines.length > TESTED.lines) && allowed !== graph)
    return (
      <p role="alert">
        This graph has {boxes.length} boxes and {lines.length} lines. Up to {TESTED.boxes} boxes and{" "}
        {TESTED.lines} lines are tested. A larger one can take long, and is hard to read.{" "}
        <button onClick={() => setAllowed(graph)}>Draw it anyway</button>
      </p>
    );
  return <Drawing key={attempt} graph={graph} onAgain={() => setAttempt(attempt + 1)} />;
}

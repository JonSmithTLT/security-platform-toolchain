import {
  columnFilteringFeature,
  createColumnHelper,
  createFilteredRowModel,
  createSortedRowModel,
  filterFn_includesString,
  globalFilteringFeature,
  rowSortingFeature,
  sortFn_alphanumeric,
  sortFn_basic,
  sortFn_text,
  tableFeatures,
  useTable,
} from "@tanstack/react-table";
import { Controls, type Edge, type Node, type NodeChangeset, ReactFlow } from "@xyflow/react";
import dagre from "dagre";
import { useCallback, useState } from "react";
import { Bar, BarChart, Tooltip, XAxis, YAxis } from "recharts";
import type { Part } from "./parts";

// A table has only the features that are named here.
const features = tableFeatures({
  columnFilteringFeature,
  globalFilteringFeature,
  rowSortingFeature,
  filteredRowModel: createFilteredRowModel(),
  sortedRowModel: createSortedRowModel(),
  filterFns: { includesString: filterFn_includesString },
  sortFns: { alphanumeric: sortFn_alphanumeric, basic: sortFn_basic, text: sortFn_text },
});
const column = createColumnHelper<typeof features, Part>();
const columns = column.columns([
  column.accessor("name", { header: "Part" }),
  column.accessor("stock", { header: "In stock", enableGlobalFilter: false }),
]);

function PartTable({ parts }: { parts: Part[] }) {
  const table = useTable({ features, columns, data: parts });
  return (
    <section>
      <label>
        Filter{" "}
        <input
          className="border p-1"
          value={table.state.globalFilter ?? ""}
          onChange={(e) => table.setGlobalFilter(e.target.value)}
        />
      </label>
      <table className="my-4 w-full text-left">
        <thead>
          {table.getHeaderGroups().map((group) => (
            <tr key={group.id}>
              {group.headers.map((header) => (
                <th key={header.id}>
                  <button onClick={header.column.getToggleSortingHandler()}>
                    <table.FlexRender header={header} />
                  </button>
                </th>
              ))}
            </tr>
          ))}
        </thead>
        <tbody>
          {table.getRowModel().rows.map((row) => (
            <tr key={row.id}>
              {row.getAllCells().map((cell) => (
                <td key={cell.id}>
                  <table.FlexRender cell={cell} />
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </section>
  );
}

const size = { width: 120, height: 40 };

/** Places each part above the parts that it needs. */
function layout(parts: Part[]) {
  const graph = new dagre.graphlib.Graph().setGraph({}).setDefaultEdgeLabel(() => ({}));
  const edges: Edge[] = [];
  for (const part of parts) graph.setNode(part.name, { ...size });
  for (const part of parts)
    for (const need of part.needs ?? []) {
      graph.setEdge(part.name, need);
      edges.push({ id: `${part.name}-${need}`, source: part.name, target: need });
    }
  dagre.layout(graph);
  const nodes: Node[] = parts.map(({ name }) => {
    const { x, y } = graph.node(name);
    return {
      id: name,
      data: { label: name },
      position: { x: x - size.width / 2, y: y - size.height / 2 },
      ...size,
    };
  });
  return { nodes, edges };
}

/** Keeps the places that a person drags the parts to. A new key gives it other parts to lay out. */
function PartGraph({ parts }: { parts: Part[] }) {
  const [{ nodes, edges }, setGraph] = useState(() => layout(parts));
  const onNodesChange = useCallback(
    (changes: NodeChangeset) => setGraph((old) => ({ ...old, nodes: changes.applyTo(old.nodes) })),
    [],
  );
  return (
    <section aria-label="What needs what" className="h-80 border">
      <ReactFlow nodes={nodes} edges={edges} onNodesChange={onNodesChange} fitView forceColorMode="light">
        <Controls />
      </ReactFlow>
    </section>
  );
}

export default function Overview({ parts }: { parts: Part[] }) {
  return (
    <div className="my-4 grid gap-6">
      <PartTable parts={parts} />
      <section aria-label="Stock">
        <BarChart width={480} height={200} data={parts}>
          <XAxis dataKey="name" />
          <YAxis />
          <Tooltip />
          <Bar dataKey="stock" fill="var(--color-brand)" isAnimationActive={false} />
        </BarChart>
      </section>
      <PartGraph key={JSON.stringify(parts.map(({ name, needs }) => [name, needs]))} parts={parts} />
    </div>
  );
}

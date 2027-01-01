import { QueryClient, QueryClientProvider, useQuery } from "@tanstack/react-query";
import { type ComponentType, lazy, Suspense, useState } from "react";
import {
  createBrowserRouter,
  NavLink,
  Route,
  RouterProvider,
  Routes,
  useBlocker,
  useSearchParams,
} from "react-router-dom";
import type { Graph } from "./layout";

// Each page loads its packages only when someone opens it.
const GraphView = lazy(() => import("./GraphView"));
const CodeView = lazy(() => import("./CodeView"));
const CompareView = lazy(() => import("./CompareView"));
const NoteEditor = lazy(() => import("./NoteEditor"));

/** Loads the data of a page, and shows it when it is there. */
function Load<Data>({ from, show: Show }: { from: string; show: ComponentType<{ data: Data }> }) {
  const reply = useQuery({
    queryKey: [from],
    queryFn: async () => {
      const answer = await fetch(`/api/${from}`);
      if (!answer.ok) throw new Error(`The server answered ${answer.status}`);
      return (await answer.json()) as Data;
    },
  });
  if (reply.isPending) return <p>Loading</p>;
  if (reply.isError) return <p role="alert">{reply.error.message}</p>;
  return <Show data={reply.data} />;
}

type Code = { name: string; text: string; before?: string };

function OneFile({ data }: { data: Code }) {
  const asked = Math.floor(Number(useSearchParams()[0].get("line"))) || 1;
  const line = Math.min(Math.max(1, asked), data.text.split("\n").length);
  return (
    <>
      <h2>
        {data.name}, line {line}
      </h2>
      <CodeView name={data.name} text={data.text} line={line} />
    </>
  );
}

function TwoVersions({ data }: { data: Code }) {
  return <CompareView name={data.name} before={data.before ?? data.text} after={data.text} />;
}

async function save(text: string) {
  const answer = await fetch("/api/note", { method: "PUT", body: JSON.stringify({ text }) });
  if (!answer.ok) throw new Error(`The server answered ${answer.status}`);
}

const Drawing = ({ data }: { data: Graph }) => <GraphView graph={data} />;

function Note({ data }: { data: { text: string } }) {
  const [unsaved, setUnsaved] = useState(false);
  useBlocker(() => unsaved && !window.confirm("The note is not saved. Leave it, and lose what you wrote?"));
  return <NoteEditor text={data.text} onSave={save} onUnsaved={setUnsaved} />;
}

function Pages() {
  return (
    <>
      <nav>
        <NavLink to="/graph">Graph</NavLink>
        <NavLink to="/code?line=12">Code</NavLink>
        <NavLink to="/compare">Compare</NavLink>
        <NavLink to="/note">Note</NavLink>
        <a href="/licenses.txt">Licenses</a>
      </nav>
      <main>
        <Suspense fallback={<p>Loading</p>}>
          <Routes>
            <Route
              path="/"
              element={<p>A graph, code, two versions of it, and a note. Choose one above.</p>}
            />
            <Route path="/graph" element={<Load from="graph" show={Drawing} />} />
            <Route path="/code" element={<Load from="code" show={OneFile} />} />
            <Route path="/compare" element={<Load from="code" show={TwoVersions} />} />
            <Route path="/note" element={<Load from="note" show={Note} />} />
          </Routes>
        </Suspense>
      </main>
    </>
  );
}
const router = createBrowserRouter([{ path: "*", element: <Pages /> }]);

export function App() {
  const [client] = useState(
    // A note that someone is writing must not be loaded again under their hands.
    () =>
      new QueryClient({
        defaultOptions: { queries: { retry: false, refetchOnWindowFocus: false, gcTime: 0 } },
      }),
  );
  return (
    <QueryClientProvider client={client}>
      <RouterProvider router={router} />
    </QueryClientProvider>
  );
}

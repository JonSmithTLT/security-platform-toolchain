import { zodResolver } from "@hookform/resolvers/zod";
import * as Dialog from "@radix-ui/react-dialog";
import { QueryClient, QueryClientProvider, useQueryClient } from "@tanstack/react-query";
import { lazy, Suspense, useState } from "react";
import { Controller, useForm } from "react-hook-form";
import { BrowserRouter, Link, Route, Routes, useParams } from "react-router-dom";
import { DateField } from "./DateField";
import { NewPart, useParts } from "./parts";

const Overview = lazy(() => import("./Overview"));

function AddPart() {
  const [open, setOpen] = useState(false);
  const client = useQueryClient();
  const form = useForm({
    resolver: zodResolver(NewPart),
    defaultValues: { name: "", stock: "", arrives: "" },
  });
  const save = form.handleSubmit(async (part) => {
    const reply = await fetch("/api/parts", { method: "POST", body: JSON.stringify(part) });
    if (!reply.ok) return form.setError("name", { message: `Not saved: ${reply.status}` });
    await client.invalidateQueries({ queryKey: ["parts"] });
    form.reset();
    setOpen(false);
  });
  const { errors } = form.formState;
  return (
    <Dialog.Root open={open} onOpenChange={setOpen}>
      <Dialog.Trigger className="rounded-lg bg-brand px-4 py-2 text-white">Add part</Dialog.Trigger>
      <Dialog.Portal>
        <Dialog.Overlay className="fixed inset-0 bg-black/50" />
        <Dialog.Content
          aria-describedby={undefined}
          className="fixed inset-x-0 top-20 mx-auto w-80 animate-in rounded-lg bg-white p-6"
        >
          <Dialog.Title className="text-lg font-bold">New part</Dialog.Title>
          <form onSubmit={save} noValidate className="mt-4 grid gap-3">
            <label className="grid">
              Name
              <input className="border p-1" {...form.register("name")} />
            </label>
            <label className="grid">
              Stock
              <input className="border p-1" type="number" {...form.register("stock")} />
            </label>
            <Controller
              control={form.control}
              name="arrives"
              render={({ field }) => (
                <DateField label="More arrive on" value={field.value} onChange={field.onChange} />
              )}
            />
            {(errors.name ?? errors.stock) && (
              <p role="alert">{errors.name?.message ?? errors.stock?.message}</p>
            )}
            <button className="rounded-lg bg-brand p-2 text-white">Save</button>
          </form>
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  );
}

function List() {
  const parts = useParts();
  if (parts.isPending) return <p>Loading</p>;
  if (parts.isError) return <p role="alert">{parts.error.message}</p>;
  return (
    <>
      <ul className="my-4 grid gap-4 md:grid-cols-3">
        {parts.data.map(({ name, stock }) => (
          <li key={name} className="rounded-lg border p-4">
            <Link to={`/parts/${encodeURIComponent(name)}`}>{name}</Link>: {stock}
          </li>
        ))}
      </ul>
      <AddPart /> <Link to="/overview">Overview</Link>
    </>
  );
}

function Detail() {
  const { name } = useParams();
  const part = useParts().data?.find((row) => row.name === name);
  if (!part) return <p>No such part</p>;
  return (
    <>
      <h2>{`${part.name}, ${part.stock} in stock`}</h2>
      {part.arrives && <p>More arrive on {part.arrives}</p>}
    </>
  );
}

function OverviewPage() {
  const parts = useParts().data;
  return <Suspense fallback={<p>Loading</p>}>{parts && <Overview parts={parts} />}</Suspense>;
}

export function App() {
  const [client] = useState(() => new QueryClient({ defaultOptions: { queries: { retry: false } } }));
  return (
    <QueryClientProvider client={client}>
      <BrowserRouter>
        <main className="mx-auto max-w-4xl p-6">
          <h1 className="text-2xl font-bold text-brand">Parts</h1>
          <Routes>
            <Route path="/" element={<List />} />
            <Route path="/overview" element={<OverviewPage />} />
            <Route path="/parts/:name" element={<Detail />} />
          </Routes>
        </main>
      </BrowserRouter>
    </QueryClientProvider>
  );
}

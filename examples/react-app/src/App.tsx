import { zodResolver } from "@hookform/resolvers/zod";
import * as Dialog from "@radix-ui/react-dialog";
import { QueryClient, QueryClientProvider, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { useForm } from "react-hook-form";
import { BrowserRouter, Link, Route, Routes, useParams } from "react-router-dom";
import { z } from "zod";

const Part = z.object({
  name: z.string().min(1, "Give the part a name"),
  stock: z.coerce.number().int().min(0, "Stock can't be negative"),
});
type Part = z.output<typeof Part>;

function useParts() {
  return useQuery({
    queryKey: ["parts"],
    queryFn: async () => {
      const reply = await fetch("/api/parts");
      if (!reply.ok) throw new Error(`The server answered ${reply.status}`);
      return z.array(Part).parse(await reply.json());
    },
  });
}

function AddPart() {
  const [open, setOpen] = useState(false);
  const client = useQueryClient();
  const form = useForm({ resolver: zodResolver(Part), defaultValues: { name: "", stock: 0 } });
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
      <AddPart />
    </>
  );
}

function Detail() {
  const { name } = useParams();
  const part = useParts().data?.find((row) => row.name === name);
  return part ? <h2>{`${part.name}, ${part.stock} in stock`}</h2> : <p>No such part</p>;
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
            <Route path="/parts/:name" element={<Detail />} />
          </Routes>
        </main>
      </BrowserRouter>
    </QueryClientProvider>
  );
}

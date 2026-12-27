import { useQuery } from "@tanstack/react-query";
import { z } from "zod";

export const Part = z.object({
  name: z.string().min(1, "Give the part a name"),
  stock: z.coerce.number().int().min(0, "Stock can't be negative"),
  needs: z.array(z.string()).optional(),
});
export type Part = z.output<typeof Part>;

export function useParts() {
  return useQuery({
    queryKey: ["parts"],
    queryFn: async () => {
      const reply = await fetch("/api/parts");
      if (!reply.ok) throw new Error(`The server answered ${reply.status}`);
      return z.array(Part).parse(await reply.json());
    },
  });
}

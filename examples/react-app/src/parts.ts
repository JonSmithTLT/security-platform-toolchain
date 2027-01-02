import { useQuery } from "@tanstack/react-query";
import { z } from "zod";

export const Part = z.object({
  name: z.string().min(1, "Give the part a name"),
  stock: z.number().int().min(0),
  needs: z.array(z.string()).optional(),
  arrives: z.iso.date().optional(),
});
export type Part = z.output<typeof Part>;

// A form gives text. Number("") is 0 and Number("1e2") is 100, so only digits count as a number.
export const NewPart = Part.extend({
  stock: z.string().trim().regex(/^\d+$/, "Give the stock as a whole number, 0 or more").transform(Number),
  arrives: z.string().transform((day) => day || undefined),
});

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

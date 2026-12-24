import "@testing-library/jest-dom/vitest";
import { cleanup, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, expect, test, vi } from "vitest";
import { App } from "./App";

const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status });

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

test("a new part is checked, sent and shown", async () => {
  const parts = [{ name: "Bolt", stock: 4 }];
  vi.stubGlobal("fetch", async (_url: string, init?: RequestInit) => {
    if (init?.method === "POST") parts.push(JSON.parse(String(init.body)));
    return json(parts);
  });
  const user = userEvent.setup();
  render(<App />);
  await user.click(await screen.findByRole("button", { name: "Add part" }));
  await user.click(screen.getByRole("button", { name: "Save" }));
  expect(await screen.findByRole("alert")).toHaveTextContent("Give the part a name");
  expect(parts).toHaveLength(1);
  await user.type(screen.getByLabelText("Name"), "Nut");
  await user.clear(screen.getByLabelText("Stock"));
  await user.type(screen.getByLabelText("Stock"), "12");
  await user.click(screen.getByRole("button", { name: "Save" }));
  expect(await screen.findByText("Nut")).toBeInTheDocument();
  expect(parts[1]).toEqual({ name: "Nut", stock: 12 });
});

test("a server error is shown", async () => {
  vi.stubGlobal("fetch", async () => json({}, 503));
  render(<App />);
  expect(await screen.findByRole("alert")).toHaveTextContent("The server answered 503");
});

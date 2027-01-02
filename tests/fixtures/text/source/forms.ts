// What TypeScript has and JavaScript has not.
import type { Stats } from "node:fs";
import { say, value } from "../run/say.mjs";

type State = "on the way" | "delivered";
type Route = `to ${State}`;
interface Parcel { "the state": State; size?: Stats }

const parcel: Parcel = { "the state": "delivered" };
const names = { first: "typed" } satisfies Record<string, string>;
say(parcel["the state"] as string);
say(names.first);
say("asserted" as string);
function label<T extends string = "default type">(text: T): string { return `Parcel ${text}`; }
say(label<"delivered">("delivered").replace("delivered", value));
declare const depot: "a declared type";

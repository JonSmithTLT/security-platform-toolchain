#!/usr/bin/env node
"use strict";
// Every form of a string in JavaScript. This "comment" has none.
import { say, value } from "../run/say.mjs";
import path from 'node:path';

say("plain");
say('a "quoted" word, a\ttab and a back\\slash');
say("first line\nsecond line\n");
say("goes on \
after a backslash");
say(`over
  two lines, "quoted"`);
say(`Hello ${value}, \${not a value}, \`tick\``);
say(`from ${say(`the depot of ${value}`) ?? value}.`);
say(String.raw`raw \n ${value}`);
say("plus " + "on one line");
say("Cannot open " + value + " for " +
    "reading");
say(value + value + " parcels");
say("caf\u00e9, caf\xe9, caf\u{e9}, café");
say("half a character \ud800");
say("one character \ud83d\ude00");
say("with a\0zero");
say("{}");
say("in " + ("brackets " + value) + ".");
say("");
say("  \n");
say(`${value}`);
say({ "a key": "a value" });
say("-".replace(/["'`]/g, ""));
say((await import("node:os")).EOL === "\n" ? "a unix" : 'no unix');
say(value.split("").map((part) => {
  say("in a longer argument");
  return part;
})["concat"]("at its end").at(-1));
export * from "node:path";
export default path;

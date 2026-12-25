"""Try each part of the reader on a small program that is in the image, and compare the answers with known ones.

It needs no network, no Ghidra Server and no file of the user. The program is zlib: its checksum functions hold numbers
that every build has, so an answer can be wrong and not only missing. It says each step on stderr, and prints one JSON
object at the end. scripts/replace_ghidra.py shows that to a person.
"""

import asyncio
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

from . import runtime


SAMPLE = Path("/usr/lib64/libz.so.1")
PROGRAM = "/libz"
READER = [sys.executable, "-B", "-m", "commands.ghidra_reader"]
# Every step ends well within this on a small machine. Only a part that hangs gets there.
SECONDS = 600
# The number that defines the checksum Adler-32, as it can be in C code.
ADLER = ("0xfff1", "65521")


class Wrong(Exception):
    """An answer that is missing, or not the known one."""


def expect(condition, text):
    if not condition:
        raise Wrong(text)


def why(log):
    """The first error in Ghidra's own log, which is gone after this program."""
    if log is None or not log.is_file():
        return ""
    text = log.read_text(encoding="utf-8", errors="replace")
    if "osgi.ee=UNKNOWN" in text:
        return ". This Ghidra cannot run scripts with the newer Java in the image"
    found = re.search(r"^.*(?:\berror: |Exception: |\bERROR ).*$", text, re.MULTILINE)
    return f". Ghidra says: {' '.join(found[0].split())[:240]}" if found else ""


def complaints(log, plugins):
    """The errors in Ghidra's own log that name a plugin. The parts can work all the same."""
    if not log.is_file():
        return []
    lines = [" ".join(line.split())[:240] for line in log.read_text(encoding="utf-8", errors="replace").splitlines()
             if re.search(r"\bERROR\b|\bWARN\b|Exception|Error:", line)]
    return list(dict.fromkeys(line for line in lines if any(re.search(rf"\b{re.escape(name)}\b", line)
                                                            for name in plugins)))[:3]


def reader(*command, log=None):
    """Run one command of the reader and return its result."""
    done = subprocess.run([*READER, *map(str, command)], stdin=subprocess.DEVNULL, capture_output=True, text=True,
                          timeout=SECONDS)
    try:
        reply = json.loads(done.stdout)
    except ValueError:
        raise Wrong("it gave no result") from None
    if reply["status"] != "ok":
        raise Wrong((reply["error"] or {}).get("message", "it failed").partition("; see ")[0] + why(log))
    return reply["result"]


def describe(work):
    result = reader("describe", work / "libz")
    expect(result["processor"] == "x86" and result["function_count"] > 100, "it found too few functions")


def analyze(work):
    result = reader("analyze", work / "libz", "--output", work / "analysis", "--project-dir", work / "project",
                    "--project-name", "sample", log=work / "analysis/raw/analyzeHeadless.log")
    expect(result["program"]["function_count"] > 100, "it found too few functions")


def export(work):
    result = reader("export-verbose", work / "libz", "--output", work / "export", log=work / "export/logs/analyzeHeadless.log")
    expect(result["state"] == "complete" and result["errors"] == 0, "it is not complete")
    expect(result["decompile_errors"] == 0, "the C code of some functions is missing")
    found = [json.loads(line) for path in sorted((work / "export/records").glob("function-*.jsonl"))
             for line in path.read_text(encoding="utf-8").splitlines()]
    code = [row["decompiled"]["c"] or "" for row in found if row["name"] == "adler32_z" and row.get("decompiled")]
    expect(any(number in text for text in code for number in ADLER), "the C code of adler32_z lacks its number 65521")


def rows(reply):
    return [row for record in reply["records"] for row in record.get("rows", [record])]


def names(key, *wanted):
    """The rows of an answer must have all these values."""
    def check(reply):
        found = {row.get(key) for row in rows(reply)}
        for value in wanted:
            expect(value in found, f"{value} is not in the answer")
    return check


def says(*wanted):
    """The rows of an answer must have one of these texts."""
    def check(reply):
        text = json.dumps(rows(reply))
        expect(any(value in text for value in wanted), f"{wanted[0]} is not in the answer")
    return check


# Each tool that an agent has, its arguments, and what the answer must show. HANDLE is the open program.
ONE, MANY = {"program_id": "HANDLE"}, {"program_ids": ["HANDLE"]}
TOOLS = (
    ("browse", {"path": "/"}, names("path", PROGRAM)),
    ("open_program", {"program_path": PROGRAM}, names("program_path", PROGRAM)),
    ("programs", {}, names("program_path", PROGRAM)),
    ("program_info", ONE, names("language", "x86:LE:64:default")),
    ("functions", ONE | {"offset": 0, "limit": 20}, names("name", "_init")),
    ("find_function", MANY | {"query": "adler32"}, names("name", "adler32_z")),
    ("read_function", ONE | {"functions": ["adler32_z"]}, says(*ADLER)),
    ("calls", ONE | {"function": "adler32", "direction": "callers", "max_depth": 1}, names("caller", "deflateSetDictionary")),
    ("references", ONE | {"target": "adler32_z"}, says("PTR_adler32_z")),
    ("find_string", MANY | {"query": "incorrect header check"}, says('"name": "inflate"')),
    ("find_number", ONE | {"value": "65521"}, names("function", "adler32_z")),
    ("close_program", ONE, None),
)


async def ask(work, found):
    """Ask what an agent asks, and write down the problem of each tool, or None."""
    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client

    server = StdioServerParameters(command=READER[0], env=dict(os.environ),
                                   args=[*READER[1:], "mcp", "--local-project", str(work / "project")])
    handle = "none"
    async with asyncio.timeout(SECONDS), stdio_client(server) as (source, target):
        async with ClientSession(source, target) as client:
            await client.initialize()
            for tool, arguments, check in TOOLS:
                arguments = json.loads(json.dumps(arguments).replace("HANDLE", handle))
                reply = (await client.call_tool(tool, arguments=arguments)).structuredContent or {}
                try:
                    expect(reply.get("status") == "ok", (reply.get("error") or {}).get("code", "no answer"))
                    if tool == "open_program":
                        handle = reply["records"][0]["program_id"]
                    if check:
                        check(reply)
                    found[tool] = None
                except Wrong as exc:
                    found[tool] = str(exc)
                except (KeyError, IndexError, TypeError):
                    found[tool] = "it gave another answer than expected"


def agents(work):
    expect((work / "project/sample.gpr").is_file(), "not tried, because the analysis failed")
    found = {}
    try:
        asyncio.run(ask(work, found))
    except Exception:
        expect(found, "the server for agents did not start")
        # Keep what the tools before it did.
        found |= {tool: "no answer" for tool, _, _ in TOOLS if tool not in found}
    wrong = [f"{tool} ({problem})" for tool, problem in found.items() if problem]
    expect(not wrong, f"{len(wrong)} of {len(TOOLS)} tools: {', '.join(wrong)}")


PARTS = (
    ("import", "Read what a program is", describe),
    ("analyze", "Analyze a program", analyze),
    ("export", "Export everything, with C code", export),
    ("agents", "Answer an agent's questions", agents),
)


def main():
    os.umask(0o077)
    found, said = [], []
    plugins = [plugin["name"] for plugin in json.loads(runtime.REPLACED.read_bytes())["plugins"]]
    with tempfile.TemporaryDirectory(prefix="try-") as folder:
        work = Path(folder)
        (work / "libz").write_bytes(SAMPLE.read_bytes())
        for name in ("project", "analysis"):
            (work / name).mkdir()
        for number, (name, text, part) in enumerate(PARTS, 1):
            print(f"{number} of {len(PARTS)}: {text}", file=sys.stderr, flush=True)
            problem = None
            try:
                part(work)
            except Wrong as exc:
                problem = str(exc)
            except subprocess.TimeoutExpired:
                problem = f"no result after {SECONDS} seconds"
            except (OSError, KeyError, TypeError, ValueError):
                problem = "it gave another answer than expected"
            found.append({"part": name, "text": text, "works": problem is None, "problem": problem})
        for log in ("analysis/raw/analyzeHeadless.log", "export/logs/analyzeHeadless.log"):
            said += [line for line in complaints(work / log, plugins) if line not in said]
    works = all(part["works"] for part in found)
    print(json.dumps({"status": "ok" if works else "partial", "parts": found, "plugin_errors": said[:5]}))
    return 0 if works else 1


if __name__ == "__main__":
    raise SystemExit(main())

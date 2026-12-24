"""Run generated C functions in a small simulator, and compare with the conditions that trace_source gives.

A condition that has to hold must be true whenever the line runs. And if a line did not run, the trace must show why:
a condition around it was false, or an exit that it lists was taken.
"""

import random
import re

import pytest

from commands import source_trace
from tests.test_source_trace import project, result

LEAVES = ("return", "goto", "abort()")


class Program:
    """One generated function: its lines, and the same as simple steps. Every condition has a name of its own."""

    def __init__(self, dice, name, labels):
        self.dice, self.lines, self.steps, self.tests = dice, [], [], 0
        self.labels, self.marks = [f"l{number}" for number in range(labels)], {}
        self.leaves = LEAVES if labels else ("return", "abort()")
        waiting = list(self.labels)
        self.add(f"void {name}(void) {{")
        self.block(3, waiting=waiting)
        for label in waiting:
            self.label(label)
            self.use()
        self.add("return; }")

    def add(self, text):
        self.lines.append(text)
        return len(self.lines)

    def step(self, *step):
        self.steps.append(list(step))
        return self.steps[-1]

    def label(self, name):
        self.add(name + ":")
        self.marks[name] = len(self.steps)

    def use(self):
        self.step("ran", self.add("g.n++;"))

    def test(self):
        self.tests += 1
        return f"c{self.tests}"

    def block(self, depth, leaves=(), out=None, again=None, waiting=()):
        """Statements, perhaps with one that leaves at the end. `out` and `again` are the steps of break and continue."""
        for _ in range(self.dice.randint(1, 3)):
            if waiting and self.dice.random() < 0.15:
                self.label(waiting.pop())
                self.use()
            self.statement(depth, out, again, waiting)
        if leaves and self.dice.random() < 0.45:
            word = self.dice.choice(leaves)
            line = self.add(f"goto {(label := self.dice.choice(self.labels))};" if word == "goto" else word + ";")
            self.step("ran", line)
            self.step("jump", label) if word == "goto" else {"break": out, "continue": again}.get(word, []).append(
                self.step("jump", None)) if word in ("break", "continue") else self.step("jump", 10 ** 9)

    def statement(self, depth, out, again, waiting):
        kind = self.dice.choice(["use", "if", "if", "if", "while", "do", "once", "ever", "switch"]) if depth else "use"
        leaves = (*self.leaves, *(["break"] if out is not None else []), *(["continue"] if again is not None else []))
        if kind == "use":
            self.use()
        elif kind == "if":
            ends = []
            for number in range(self.dice.randint(1, 3)):
                name = self.test()
                self.add(("} else " if number else "") + f"if ({name}) {{")
                skip = self.step("test", name, None)
                self.block(depth - 1, leaves, out, again, waiting)
                ends.append(self.step("jump", None))
                skip[2] = len(self.steps)
            if self.dice.random() < 0.4:
                self.add("} else {")
                self.block(depth - 1, leaves, out, again, waiting)
            self.add("}")
            self.land(ends)
        elif kind == "switch":
            name, ends = self.test(), []
            self.add(f"switch ({name}) {{")
            labels = [f"case {number}" for number in range(self.dice.randint(1, 3))]
            if self.dice.random() < 0.5:
                labels[-1] = "default"
            head = self.step("switch", name, {})
            for label in labels:
                self.add(label + ":")
                head[2][label] = len(self.steps)
                self.block(depth - 1, ("break", *leaves), ends, again, waiting)
            self.add("}")
            head[2][None] = len(self.steps)
            self.land(ends)
        else:
            name = {"once": "0", "ever": ""}[kind] if kind in ("once", "ever") else self.test()
            start, ends, turns = len(self.steps), [], []
            self.add({"while": f"while ({name}) {{", "ever": "for (;;) {"}.get(kind, "do {"))
            if kind == "while":
                ends.append(self.step("test", name, None))
            self.block(depth - 1, (*self.leaves, "break", "continue"), ends, turns, waiting)
            self.add("}" if kind in ("while", "ever") else f"}} while ({name});")
            self.land(turns)
            if kind == "do":
                ends.append(self.step("test", name, None))
            if kind != "once":
                self.step("jump", start)
            self.land(ends)

    def land(self, steps):
        for step in steps:
            step[-1] = len(self.steps)

    def run(self):
        """Take a random way through. Return the lines that ran, each with the last value of every condition before it.

        The second part is each condition with all values it had. A way that does not end gives None.
        """
        ran, last, seen, odds, at = {}, {}, set(), {}, 0
        for _ in range(400):
            if at >= len(self.steps):
                return ran, seen
            kind, name, *rest = self.steps[at]
            at += 1
            if kind == "ran":
                ran.setdefault(name, []).append(dict(last))
            elif kind == "jump":
                at = self.marks.get(name, name)
            elif kind == "test":
                last[name] = self.dice.random() < odds.setdefault(name, self.dice.choice([0, 0.5, 1, 1]))
                seen.add((name, last[name]))
                at = at if last[name] else rest[0]
            else:
                value = self.dice.choice([*(label for label in rest[0] if label), *([] if "default" in rest[0] else [None])])
                last[name] = value
                seen |= {(name, label) for label in rest[0] if label != value}
                at = rest[0][value]
        return None


def false(condition, seen):
    """Whether a condition was false at some time. One that a jump can go around also explains a line that did not run."""
    kind, text = condition["kind"], condition["text"]
    if kind == "label":
        return False
    name = re.search(r"c\d+", text)[0]
    if kind == "case":
        return all((name, label) in seen for label in text.partition(") ")[2].split(", "))
    return (name, text.startswith("!")) in seen


def before(answer, function, point):
    """The conditions of the gotos to the label above a line, and of those to a label above such a goto."""
    names, out = [entry["text"] for entry in point.get("when", ()) if entry["kind"] == "label"], []
    for name in names:
        for _, guards, _ in function.labels[name]["gotos"]:
            out += answer.guards(function, guards, ())
            names += [entry["text"] for entry in out if entry["kind"] == "label" and entry["text"] not in names]
        above = function.labels[name]["above"]
        names += [above] if above and above not in names else []
    return out


def holds(condition, last):
    kind, text = condition["kind"], condition["text"]
    if kind == "label" or condition.get("bypassed"):
        return True
    name = re.search(r"c\d+", text)[0]
    if kind == "case":
        return last.get(name) in text.partition(") ")[2].split(", ")
    return last.get(name) is not text.startswith("!")


@pytest.mark.parametrize("body,when,may", [
    # Labels: every goto comes after the first return, or only a goto leads to the line.
    ("if(a){ if(b) return 1; }\nfor(;c;){ if(b) goto next; h(); next: ; }\ng.n++;", [], [("a", "b")]),
    ("if(a) return 1;\nretry: g.n++;\nif(c) goto retry;", ["retry", "!(a)"], []),
    ("if(a){ if(b) return 1; }\nretry: g.n++;\nif(c) goto retry;", ["retry"], [("a", "b")]),
    ("if(a) goto out;\nif(b) return 1;\nout: g.n++;", ["out"], [("b",)]),
    ("if(b) goto bad;\nif(a){ if(c) return 1; }\nreturn 0;\nbad: g.n++;", ["bad"], []),
    ("switch(a){ case 1: if(b) return 1; break; case 2: x: h(); }\ng.n++;", [], [("switch (a)", "switch (a) case 1", "b")]),
    # A loop that runs once is only a block, so its exits are told once.
    ("if(a){ if(b) return 1; }\nCHECK(c);\ng.n++;\nout:", ["!(!(c))"], [("a", "b")]),
    ("if(a){ if(b) return 1; if(c) return 2; }\ng.n++;", [], [("a", "b"), ("a", "c")]),
    ("if(a){ if(b) while(1); }\ng.n++;", [], [("a", "b")]),
    ("switch(a){ case 1: { if(b) return 1;\ncase 2: g.n++; } }", ["switch (a) case 2", "switch (a) case 1"], [("b",)]),
    # What the second review found.
    ("h2(HERE);\nh2(HERE);\ng.n++;", ["here"], []),
    ("if(a) goto x;\nreturn 0;\nx:\nif(b) { if(c) return 1; }\ng.n++;", ["x"], [("b", "c")]),
    ("for(;;){\n if(b){ if(c) return 1; }\n if(a) goto out;\n}\nout: g.n++;", ["out"], [("for ()", "b", "c")]),
    ("for(;;){\n if(a) goto out;\n if(b) return 1;\n}\nout: g.n++;", ["out"], [("for ()", "b")]),
    ("again:\nif(b){ if(c) return 1; }\nif(a) goto out;\nif(h()) return 2;\ngoto again;\nout: g.n++;", ["out"],
     [("h()",), ("b", "c")]),
    ("switch(a){ case 1: if(b) return 1; goto out; default: goto out; }\nout: g.n++;", ["out"],
     [("switch (a)", "switch (a) case 1", "b")]),
    ("if(a) goto bad;\nif(b) { if(c) return 1; }\nreturn 0;\nbad: g.n++;", ["bad"], []),
    ("for(;;){ int r = ({ if(a) break; 1; }); if(b) return r; }\ng.n++;", [], [("for ()", "b")]),
    ("if(a){ if(b){ hang: h(); goto hang; } }\ng.n++;", [], [("a", "b")]),
    # And the third.
    ("h();\nx: g.n++;\nif(b) return 1;\ngoto *(&&x + a);", ["x"], []),
    ("static void *t[] = {&&x, &&y};\nif(b) return 1;\nx: g.n++;\ny: h();\ngoto *t[a];", ["x", "!(b)"], []),
    ('asm goto("x" : : "r"(c) : "memory" : L);\nif(b) return 1;\nL: g.n++;', ["L"], [("b",)]),
    ('asm goto("x" : : : : out, L);\ng.n++;\nout: L:', [], [("asm goto",)]),
    ('if(b) return 1;\nasm("nop" : : : "memory");\nL: g.n++;', ["L", "!(b)"], []),
    ("a || (abort(), 0);\ng.n++;", [], [("an expression", "!(a)")]),
    ("if(({ if(b) return 1; c; })) h();\ng.n++;", [], [("an expression", "b")]),
    ("if(b) (void)exit(1);\ng.n++;", ["!(b)"], []),
])
def test_one_exit(tmp_path, body, when, may):
    text = ("struct s { int n; } g; int h(void); void h2(unsigned long);\n"
            "#define HERE ({ __label__ here; here: (unsigned long)&&here; })\n#define CHECK(x) do { if (!(x)) goto out; } while (0)\n"
            f"int f(int a, int b, int c) {{\n{body}\nreturn 0; }}\n")
    line = next(number for number, row in enumerate(text.split("\n"), 1) if "g.n++" in row)
    answer = result(project(tmp_path / "one", {"a.c": text}), at=f"a.c:{line}")
    point = next(point for point in answer["points"] if point.get("fields"))
    assert [condition["text"] for condition in point.get("when", ())] == when
    assert [(entry["text"], *at.get("when", ())) for entry in point.get("may_exit", ()) for at in entry["exits"]] == may


def test_exits_that_do_not_fit_are_only_counted(tmp_path, monkeypatch):
    where = project(tmp_path / "large", {"a.c": "int n;\nvoid f(int a, int b) {\n" + "if (a) { if (b) return; }\n" * 9 + "n++;\n}\n"})
    whole = result(where, name="n")["sites"][0]
    assert len(whole["may_exit"]) == 2 and whole["may_exit_total"] == 9
    monkeypatch.setattr(source_trace, "MAX_RESPONSE", 700)
    short = result(where, name="n")["sites"][0]
    assert "may_exit" not in short and short["may_exit_total"] == 9


def test_a_long_function_is_still_read(tmp_path):
    rows = "".join(f"if (a == {number}) {{ if (b) return; }}\n" for number in range(5000))
    answer = result(project(tmp_path / "long", {"a.c": "int n;\nvoid f(int a, int b) {\n" + rows + "n++;\n}\n"}), name="n")
    assert answer["sites"][0]["may_exit_total"] == 5000


@pytest.mark.parametrize("labels", [0, 1, 3])
def test_every_line_that_did_not_run_has_a_reason(tmp_path, labels):
    dice = random.Random(7)
    programs = [Program(dice, f"f{number}", labels) for number in range(60)]
    files = {f"f{number}.c": "\n".join(program.lines) + "\n" for number, program in enumerate(programs)}
    source_trace._projects.clear()
    result(project(tmp_path / "exits", {"g.h": "struct s { int n; } g;\n", **files}), name="g.n", limit=1)
    (known,), missing, wrong, listed, taken = source_trace._projects.values(), [], [], set(), set()
    source_trace._projects.clear()
    answer = source_trace.Answer(known)
    for number, program in enumerate(programs):
        points = {line: answer.at(f"f{number}.c:{line}")[1]["points"][0]
                  for line, text in enumerate(program.lines, 1) if text == "g.n++;"}
        ways = [way for way in (program.run() for _ in range(150)) if way]
        function = next(one for facts in [known.index.facts[f"f{number}.c"]] for one in facts.functions)
        for line, point in points.items():
            when = point.get("when", ())
            exits = {at["line"] for entry in point.get("may_exit", ()) for at in entry["exits"]}
            why = [*when, *before(answer, function, point)]
            if not any(line in ran for ran, _ in ways):
                continue        # only behind code that always leaves
            listed |= {(number, line, at) for at in exits if any(at in ran for ran, _ in ways)}
            for ran, seen in ways:
                if line not in ran:
                    taken |= {(number, line, at) for at in exits if at in ran}
                    if not any(false(condition, seen) for condition in why) and not any(at in ran for at in exits):
                        missing.append((number, line))
                wrong += [(number, line, condition["text"]) for condition in when
                          if not all(holds(condition, last) for last in ran.get(line, ()))]
    assert sorted(set(missing)) == []
    assert sorted(set(wrong)) == []
    assert len(listed) > 1000 and len(taken) > 0.95 * len(listed)       # and no exit is listed that never matters

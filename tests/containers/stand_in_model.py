"""A stand-in for the model behind Claude Code and Codex. It asks the client to run given commands, one after the other, and notes what each gave.

So the client itself decides what may run, with its real rules and sandbox, and no account or token is needed.
"""

import contextlib
import http.server
import itertools
import json
import threading

numbers = itertools.count(1)


def event(kind, **more):
    return f"event: {kind}\ndata: {json.dumps({'type': kind, **more})}\n\n"


def for_claude(asked, commands, seen):
    """The next answer in the form of the Messages API."""
    results = [block for message in asked["messages"] if isinstance(message["content"], list) for block in message["content"] if block.get("type") == "tool_result"]
    tools = any(tool.get("name") == "Bash" for tool in asked.get("tools", ()))   # Claude Code asks other things too, such as for a title.
    if tools:
        seen[:] = [said(one.get("content")) for one in results]
    start = event("message_start", message={"id": f"msg_{next(numbers)}", "type": "message", "role": "assistant", "model": asked.get("model"), "content": [], "stop_reason": None,
                                            "stop_sequence": None, "usage": {"input_tokens": 1, "output_tokens": 1}})
    if tools and len(results) < len(commands):
        block = event("content_block_start", index=0, content_block={"type": "tool_use", "id": f"toolu_{next(numbers)}", "name": "Bash", "input": {}}) + \
            event("content_block_delta", index=0, delta={"type": "input_json_delta", "partial_json": json.dumps({"command": commands[len(results)], "description": "next", "timeout": 600000})})
        why = "tool_use"
    else:
        block = event("content_block_start", index=0, content_block={"type": "text", "text": ""}) + event("content_block_delta", index=0, delta={"type": "text_delta", "text": "done"})
        why = "end_turn"
    return start + block + event("content_block_stop", index=0) + event("message_delta", delta={"stop_reason": why, "stop_sequence": None}, usage={"output_tokens": 1}) + event("message_stop")


def for_codex(asked, commands, seen):
    """The next answer in the form of the Responses API."""
    results = [one for one in asked.get("input", ()) if isinstance(one, dict) and one.get("type") == "function_call_output"]
    seen[:] = [said(one.get("output")) for one in results]
    number = f"resp_{next(numbers)}"
    if len(results) < len(commands):
        now = commands[len(results)]
        item = {"type": "function_call", "call_id": f"call_{next(numbers)}", "name": "exec_command" if isinstance(now, str) else now.get("tool", "exec_command"),
                "arguments": json.dumps({"cmd": now, "yield_time_ms": 300000} if isinstance(now, str) else now["with"])}
    else:
        item = {"type": "message", "role": "assistant", "id": "last", "content": [{"type": "output_text", "text": "done"}]}
    used = {"input_tokens": 1, "input_tokens_details": None, "output_tokens": 1, "output_tokens_details": None, "total_tokens": 2}
    return event("response.created", response={"id": number}) + event("response.output_item.done", item=item) + event("response.completed", response={"id": number, "usage": used})


def said(content):
    return content if isinstance(content, str) else "".join(part.get("text", "") for part in content or ())


@contextlib.contextmanager
def model(commands, told=None):
    """(its port, the list that gets what each command gave). `told` gets the text of each request, with all that the model reads."""
    seen = []

    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *_):
            pass

        def reply(self, body, kind="application/json"):
            self.send_response(200)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            self.reply(b'{"data": [], "models": []}')

        do_HEAD = do_GET

        def do_POST(self):
            text = self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}"
            asked = json.loads(text)
            if told is not None:
                told.append(text.decode())
            if "count_tokens" in self.path:
                self.reply(b'{"input_tokens": 1}')
            elif "messages" in self.path or "responses" in self.path:
                self.reply((for_claude if "messages" in self.path else for_codex)(asked, commands, seen).encode(), "text/event-stream")
            else:
                self.reply(b"{}")
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield server.server_port, seen
    finally:
        server.shutdown()
        server.server_close()

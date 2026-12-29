"""Stands in for the model of Claude Code and Codex, so that the real clients run without an account and without cost.

    python3.12 model.py PORT LOG CALLS

CALLS is a JSON list such as [{"tool": "mcp__spt-search__search", "input": {"query": "water"}}]. The first request that offers
tools gets the first call as its answer, the next one the second, and then the word "done". LOG gets every request, so a check
can read what a model would have been told, and what came back from the tools."""

import http.server
import json
import sys


def claude(body, calls):
    """The events of Anthropic's Messages API."""
    asked = [part for message in body["messages"] if isinstance(message["content"], list) for part in message["content"]
             if part.get("type") == "tool_result"]
    call = calls[len(asked)] if body.get("tools") and len(asked) < len(calls) else None
    usage = {"input_tokens": 1, "output_tokens": 1}
    yield "message_start", {"message": {"id": "msg_1", "type": "message", "role": "assistant", "model": body.get("model", ""), "content": [],
                                        "stop_reason": None, "stop_sequence": None, "usage": usage}}
    if call:
        yield "content_block_start", {"index": 0, "content_block": {"type": "tool_use", "id": f"toolu_{len(asked)}", "name": call["tool"], "input": {}}}
        yield "content_block_delta", {"index": 0, "delta": {"type": "input_json_delta", "partial_json": json.dumps(call["input"])}}
    else:
        yield "content_block_start", {"index": 0, "content_block": {"type": "text", "text": ""}}
        yield "content_block_delta", {"index": 0, "delta": {"type": "text_delta", "text": "done"}}
    yield "content_block_stop", {"index": 0}
    yield "message_delta", {"delta": {"stop_reason": "tool_use" if call else "end_turn", "stop_sequence": None}, "usage": usage}
    yield "message_stop", {}


def codex(body, calls):
    """The events of OpenAI's Responses API."""
    asked = [item for item in body["input"] if item.get("type", "").endswith("_output")]
    if body.get("tools") and len(asked) < len(calls):
        call = calls[len(asked)]
        item = {"type": "function_call", "id": f"fc_{len(asked)}", "call_id": f"call_{len(asked)}", "name": call["tool"],
                "arguments": json.dumps(call["input"])}
        if "namespace" in call:
            item["namespace"] = call["namespace"]
    else:
        item = {"type": "message", "id": "msg_1", "role": "assistant", "content": [{"type": "output_text", "text": "done", "annotations": []}]}
    yield "response.created", {"response": {"id": "resp_1"}}
    yield "response.output_item.done", {"output_index": 0, "item": item}
    yield "response.completed", {"response": {"id": "resp_1", "usage": {"input_tokens": 1, "output_tokens": 1, "total_tokens": 2}}}


class Model(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        with open(sys.argv[2], "a", encoding="utf-8") as log:
            log.write(json.dumps({"path": self.path, "body": body}) + "\n")
        if "count_tokens" in self.path:
            text = json.dumps({"input_tokens": 1})
        elif "stream" in body and not body["stream"]:
            text = json.dumps({"id": "msg_1", "type": "message", "role": "assistant", "model": body.get("model", ""), "stop_reason": "end_turn",
                               "stop_sequence": None, "content": [{"type": "text", "text": "done"}], "usage": {"input_tokens": 1, "output_tokens": 1}})
        else:
            events = (codex if "responses" in self.path else claude)(body, json.loads(sys.argv[3]))
            text = "".join(f"event: {name}\ndata: {json.dumps({'type': name} | data)}\n\n" for name, data in events)
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream" if text.startswith("event") else "application/json")
        self.end_headers()
        self.wfile.write(text.encode())

    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b'{"data": [], "models": []}')

    def log_message(self, *_):
        pass


if __name__ == "__main__":
    http.server.ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), Model).serve_forever()

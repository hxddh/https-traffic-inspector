package body

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

func TestLLM_StreamsAndCompleteResponses(t *testing.T) {
	for _, tc := range []struct {
		name, ct, body                     string
		text, reasoning, tool, id, args    string
		stop                               string
		in, out, cacheRead, cacheW, reason int64
	}{
		{
			name: "anthropic stream", ct: "text/event-stream",
			body: `data: {"type":"message_start","message":{"model":"m","usage":{"input_tokens":10,"cache_read_input_tokens":7,"cache_creation_input_tokens":3,"output_tokens":1}}}

data: {"type":"content_block_start","index":0,"content_block":{"type":"thinking","thinking":""}}

data: {"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":"hmm"}}

data: {"type":"content_block_start","index":1,"content_block":{"type":"text","text":""}}

data: {"type":"content_block_delta","index":1,"delta":{"type":"text_delta","text":"hi"}}

data: {"type":"content_block_start","index":2,"content_block":{"type":"tool_use","id":"t1","name":"search","input":{}}}

data: {"type":"content_block_delta","index":2,"delta":{"type":"input_json_delta","partial_json":"{\"q\":"}}

data: {"type":"content_block_delta","index":2,"delta":{"type":"input_json_delta","partial_json":"1}"}}

data: {"type":"message_delta","delta":{"stop_reason":"tool_use"},"usage":{"output_tokens":20}}

`,
			text: "hi", reasoning: "hmm", tool: "search", id: "t1", args: `{"q":1}`, stop: "tool_use", in: 10, out: 20, cacheRead: 7, cacheW: 3,
		},
		{
			name: "anthropic complete", ct: "application/json",
			body: `{"type":"message","role":"assistant","model":"m","content":[{"type":"thinking","thinking":"hmm"},{"type":"text","text":"hi"},{"type":"tool_use","id":"t1","name":"search","input":{"q":1}}],"stop_reason":"tool_use","usage":{"input_tokens":10,"output_tokens":20}}`,
			text: "hi", reasoning: "hmm", tool: "search", id: "t1", args: `{"q":1}`, stop: "tool_use", in: 10, out: 20,
		},
		{
			name: "openai chat stream", ct: "text/event-stream",
			body: `data: {"model":"m","choices":[{"delta":{"reasoning_content":"hmm"}}]}

data: {"model":"m","choices":[{"delta":{"content":"hi","tool_calls":[{"index":0,"id":"t1","function":{"name":"search","arguments":""}}]}}]}

data: {"model":"m","choices":[{"delta":{"tool_calls":[{"index":0,"function":{"arguments":"{\"q\":"}}]}}]}

data: {"model":"m","choices":[{"delta":{"tool_calls":[{"index":0,"function":{"arguments":"1}"}}]},"finish_reason":"tool_calls"}]}

data: {"model":"m","choices":[],"usage":{"prompt_tokens":10,"completion_tokens":20,"prompt_tokens_details":{"cached_tokens":7},"completion_tokens_details":{"reasoning_tokens":5}}}

data: [DONE]

`,
			text: "hi", reasoning: "hmm", tool: "search", id: "t1", args: `{"q":1}`, stop: "tool_calls", in: 10, out: 20, cacheRead: 7, reason: 5,
		},
		{
			name: "openai chat complete", ct: "application/json",
			body: `{"object":"chat.completion","model":"m","choices":[{"message":{"content":"hi","tool_calls":[{"id":"t1","function":{"name":"search","arguments":"{\"q\":1}"}}]},"finish_reason":"tool_calls"}],"usage":{"prompt_tokens":10,"completion_tokens":20}}`,
			text: "hi", tool: "search", id: "t1", args: `{"q":1}`, stop: "tool_calls", in: 10, out: 20,
		},
		{
			name: "openai responses stream", ct: "text/event-stream",
			body: `data: {"type":"response.created","response":{"model":"m","status":"in_progress"}}

data: {"type":"response.reasoning_summary_text.delta","delta":"hmm"}

data: {"type":"response.output_text.delta","delta":"hi"}

data: {"type":"response.output_item.added","item":{"type":"function_call","id":"fc1","call_id":"t1","name":"search","arguments":""}}

data: {"type":"response.function_call_arguments.delta","item_id":"fc1","delta":"{\"q\":"}

data: {"type":"response.function_call_arguments.delta","item_id":"fc1","delta":"1}"}

data: {"type":"response.output_item.done","item":{"type":"function_call","id":"fc1","call_id":"t1","name":"search","arguments":"{\"q\":1}"}}

data: {"type":"response.completed","response":{"model":"m","status":"completed","output":[{"type":"message","content":[{"type":"output_text","text":"hi"}]}],"usage":{"input_tokens":10,"output_tokens":20}}}

`,
			text: "hi", reasoning: "hmm", tool: "search", id: "t1", args: `{"q":1}`, stop: "completed", in: 10, out: 20,
		},
		{
			name: "openai responses complete", ct: "application/json",
			body: `{"object":"response","model":"m","status":"completed","output":[{"type":"reasoning","summary":[{"type":"summary_text","text":"hmm"}]},{"type":"message","content":[{"type":"output_text","text":"hi"}]},{"type":"function_call","id":"fc1","call_id":"t1","name":"search","arguments":"{\"q\":1}"}],"usage":{"input_tokens":10,"output_tokens":20,"output_tokens_details":{"reasoning_tokens":5}}}`,
			text: "hi", reasoning: "hmm", tool: "search", id: "t1", args: `{"q":1}`, stop: "completed", in: 10, out: 20, reason: 5,
		},
		{
			name: "gemini stream", ct: "text/event-stream",
			body: `data: {"modelVersion":"m","candidates":[{"content":{"parts":[{"text":"hmm","thought":true},{"text":"hi"}]}}]}

data: {"modelVersion":"m","candidates":[{"content":{"parts":[{"functionCall":{"name":"search","args":{"q":1}}}]},"finishReason":"STOP"}],"usageMetadata":{"promptTokenCount":10,"candidatesTokenCount":20,"thoughtsTokenCount":5,"cachedContentTokenCount":7}}

`,
			text: "hi", reasoning: "hmm", tool: "search", args: `{"q":1}`, stop: "STOP", in: 10, out: 20, cacheRead: 7, reason: 5,
		},
		{
			name: "ollama stream", ct: "application/x-ndjson",
			body: `{"model":"m","message":{"content":"h"},"done":false}
{"model":"m","message":{"content":"i"},"done":false}
{"model":"m","message":{"content":"","tool_calls":[{"function":{"name":"search","arguments":{"q":1}}}]},"done":true,"done_reason":"stop","prompt_eval_count":10,"eval_count":20}
`,
			text: "hi", tool: "search", args: `{"q":1}`, stop: "stop", in: 10, out: 20,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, _ := Render(http.Header{"Content-Type": {tc.ct}}, []byte(tc.body), false, int64(len(tc.body)), 4000)
			var l LLMInfo
			switch {
			case r.Stream != nil:
				s := r.Stream
				l = LLMInfo{s.Model, s.Assembled, s.Reasoning, s.ToolCalls, s.ToolInputs, s.StopReason, s.Usage}
			case r.LLM != nil:
				l = *r.LLM
			default:
				t.Fatalf("not recognised: %+v", r)
			}
			if l.Model != "m" || l.Assembled != tc.text || l.Reasoning != tc.reasoning || l.StopReason != tc.stop {
				t.Errorf("%+v", l)
			}
			if len(l.ToolInputs) != 1 || l.ToolInputs[0] != (ToolCall{tc.tool, tc.id, tc.args}) || strings.Join(l.ToolCalls, ",") != tc.tool {
				t.Errorf("tools %+v, names %v", l.ToolInputs, l.ToolCalls)
			}
			for k, want := range map[string]int64{"input_tokens": tc.in, "output_tokens": tc.out, "cache_read_tokens": tc.cacheRead, "cache_write_tokens": tc.cacheW, "reasoning_tokens": tc.reason} {
				if l.Usage[k] != want {
					t.Errorf("%s = %d, want %d", k, l.Usage[k], want)
				}
			}
		})
	}
}

func TestLLM_OtherJSONIsLeftAlone(t *testing.T) {
	for _, b := range []string{
		`{"model":"Civic","usage":{"km":3}}`,
		`{"type":"message","content":["x"]}`,
		`{"candidates":[{"name":"Ada"}]}`,
		`{"choices":[{"id":1}],"model":"poll"}`,
		`{"object":"list","data":[]}`,
		`{"model":"x","done":true}`,
	} {
		if r, _ := Render(http.Header{"Content-Type": {"application/json"}}, []byte(b), false, int64(len(b)), 1000); r.LLM != nil {
			t.Errorf("%s taken for a model response: %+v", b, r.LLM)
		}
	}
}

func TestRPCMethod(t *testing.T) {
	for in, want := range map[string]string{
		`{"jsonrpc":"2.0","method":"eth_call","params":[]}`:                  "eth_call",
		`{"jsonrpc":"2.0","method":"tools/call","params":{"name":"search"}}`: "tools/call search",
		`{"method":"x"}`:                       "",
		`{"jsonrpc":"2.0","id":1,"result":{}}`: "",
		`[{"jsonrpc":"2.0","method":"a"},{"jsonrpc":"2.0","method":"b"},{"jsonrpc":"2.0","method":"c"},{"jsonrpc":"2.0","method":"d"}]`: "a, b, c (+1)",
	} {
		v, err := ParseJSON([]byte(in))
		if err != nil {
			t.Fatal(err)
		}
		if got := RPCMethod(v); got != want {
			t.Errorf("%s = %q, want %q", in, got, want)
		}
	}
}

func TestGRPC_CompressedMessagesAreDecoded(t *testing.T) {
	var z bytes.Buffer
	w := gzip.NewWriter(&z)
	w.Write([]byte{0x08, 0x05}) //nolint:errcheck
	w.Close()                   //nolint:errcheck
	msg := append([]byte{1, 0, 0, 0, byte(z.Len())}, z.Bytes()...)
	r, _ := Render(http.Header{"Content-Type": {"application/grpc"}, "Grpc-Encoding": {"gzip"}}, msg, false, int64(len(msg)), 1000)
	if len(r.GRPC) != 1 || r.GRPC[0].Undecoded || r.GRPC[0].DecodedSize != 2 || r.GRPC[0].Fields == nil {
		b, _ := json.Marshal(r)
		t.Errorf("%s", b)
	}
	// Without the encoding it stays undecoded.
	if m, _ := DecodeGRPC(msg, ""); !m[0].Undecoded {
		t.Errorf("%+v", m)
	}
}

// Many small messages must not add up to more memory than one may use.
func TestGRPC_DecompressionIsBoundedOverall(t *testing.T) {
	var z bytes.Buffer
	w := gzip.NewWriter(&z)
	w.Write(make([]byte, 4<<20)) //nolint:errcheck
	w.Close()                    //nolint:errcheck
	one := append([]byte{1, 0, byte(z.Len() >> 16), byte(z.Len() >> 8), byte(z.Len())}, z.Bytes()...)
	msgs, _ := DecodeGRPC(bytes.Repeat(one, 10), "gzip")
	total := 0
	for _, m := range msgs {
		total += m.DecodedSize
	}
	if len(msgs) != 10 || total > MaxDecompressed {
		t.Errorf("%d messages, %d bytes decompressed", len(msgs), total)
	}
}

func TestRender_DecodedSize(t *testing.T) {
	var z bytes.Buffer
	w := gzip.NewWriter(&z)
	w.Write(bytes.Repeat([]byte("a"), 5000)) //nolint:errcheck
	w.Close()                                //nolint:errcheck
	r, _ := Render(http.Header{"Content-Type": {"text/plain"}, "Content-Encoding": {"gzip"}}, z.Bytes(), false, int64(z.Len()), 1000)
	if r.DecodedSize != 5000 || r.Size != int64(z.Len()) {
		t.Errorf("size %d decoded %d", r.Size, r.DecodedSize)
	}
}
